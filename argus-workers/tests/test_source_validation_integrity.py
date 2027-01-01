"""Source-validation integrity: real PoCs, source tracing and Git history.

The four rules under test:

1. no vulnerability is confirmed without a reproducible PoC;
2. a PoC is a real target interaction, never a mocked response;
3. a source function is assessed with its interactions, not in isolation;
4. Git history says whether the issue is known, fixed, reverted or intended.

Where a PoC is involved the tests drive a real local HTTP server, and where
history is involved they build a real Git repository. Mocks are only used to
*prove* that a mocked response cannot confirm.
"""

from __future__ import annotations

import subprocess
from datetime import UTC, datetime, timedelta

import pytest

from tests.verification_support import (
    safe_handler,
    serve,
    sqli_finding,
    vulnerable_sqli_handler,
)
from tools.source_context import analyze_source_finding, investigate_history
from tools.verification.contracts import contract_by_id
from tools.verification.finding_promoter import promote_finding
from tools.verification.proof_status import ProofStatus
from tools.verification.reproduction_engine import ReproductionEngine

SQLI_CONTRACT = contract_by_id("sql-injection-differential-response")


@pytest.fixture(autouse=True)
def _test_environment(request, monkeypatch):
    """Declare this process a verification test run (production never does)."""
    from tests import spec_authority_support as support

    monkeypatch.setenv("ARGUS_VERIFICATION_TEST_ENV", "1")
    support.install(monkeypatch)
    support.wrap_promote_finding(monkeypatch, request.module)
    yield
    support.clear()


def _engine(**kwargs) -> ReproductionEngine:
    return ReproductionEngine(allow_internal=True, **kwargs)


def _reproduce(engine: ReproductionEngine, finding: dict, target: str, **kwargs):
    return engine.reproduce(
        finding,
        target,
        engagement_id="eng-integrity",
        allowed_targets=["127.0.0.1"],
        mode="allowlist",
        **kwargs,
    )


def _promote(outcome: dict, *, contract=SQLI_CONTRACT, **overrides) -> dict:
    kwargs = {
        "completed": outcome.get("completed", True),
        "supported": outcome.get("supported", True),
        "blocked": outcome.get("blocked", False),
        "inconclusive": outcome.get("inconclusive", False),
        "evidence_refs": ["evidence/request.txt", "evidence/response.json"],
        "control_refs": outcome.get("control_refs") or (),
        "contract": contract,
        "verifier_version": outcome.get("verifier_version", ""),
        "real_http": (outcome.get("evidence") or {}).get("real_http"),
    }
    kwargs.update(overrides)
    return promote_finding(
        {"id": "f-1", "type": "SQL_INJECTION", "confidence": 0.2},
        0.9,
        outcome.get("reproduced"),
        **kwargs,
    )


class _CannedClient:
    """An injected client that answers like a vulnerable target would.

    It emits a SQL error marker only for the injection value, exactly as a
    real vulnerable target would, so the differential oracle reproduces.
    """

    def __init__(self):
        self.calls: list[str] = []

    async def request(self, method, url, **kwargs):
        self.calls.append(url)
        from urllib.parse import parse_qs, urlsplit

        value = (parse_qs(urlsplit(url).query).get("q") or [""])[0]
        injection = "'" in value or "--" in value

        class _Response:
            status_code = 500 if injection else 200
            headers = {"content-type": "text/html"}
            text = (
                "You have an error in your SQL syntax"
                if injection
                else "welcome"
            )
            url = ""

        response = _Response()
        response.url = url
        return response

    async def aclose(self):
        pass


# ── 1. A real PoC confirms through the existing pipeline ─────────────


class TestRealPocConfirms:
    def test_a_real_http_reproduction_confirms(self):
        with serve(vulnerable_sqli_handler()) as base:
            finding = sqli_finding(f"{base}/search")
            outcome = _reproduce(_engine(), finding, base)

        assert outcome["reproduced"] is True
        assert outcome["evidence"]["real_http"] is True
        promoted = _promote(outcome)
        assert promoted["status"] == "CONFIRMED"
        assert promoted["proof_status"] == ProofStatus.REPRODUCED.value

    def test_a_safe_target_is_a_negative_not_a_confirmation(self):
        with serve(safe_handler()) as base:
            outcome = _reproduce(_engine(), sqli_finding(f"{base}/search"), base)

        assert outcome["reproduced"] is False
        assert _promote(outcome)["status"] != "CONFIRMED"

    def test_the_engine_attested_confirmation_persists_the_attestation(self):
        """The real-HTTP attestation travels with the proof to persistence."""
        from database.verification_provenance import verifier_provenance_error

        with serve(vulnerable_sqli_handler()) as base:
            outcome = _reproduce(_engine(), sqli_finding(f"{base}/search"), base)
        promoted = _promote(outcome)

        assert promoted["status"] == "CONFIRMED"
        assert promoted["evidence"]["real_http"] is True
        # The verification agent persists the attestation beside its proof
        # through evidence_with_proof, and the graph's own rule accepts that
        # row. Proof refs come from the collector's artifacts in production;
        # here one stands in for them.
        from tools.verification.proof_status import evidence_with_proof

        evidence = evidence_with_proof({**promoted, "proof_evidence_refs": ["evidence/request.txt"]})
        assert verifier_provenance_error(
            evidence, source_tool="verification_agent"
        ) is None
        # Without the attestation the same row is refused.
        without = {k: v for k, v in evidence.items() if k != "real_http"}
        assert verifier_provenance_error(
            without, source_tool="verification_agent"
        ) is not None


# ── 2. A mocked response cannot produce a production confirmation ───


class TestMockedResponseCannotConfirm:
    def test_an_injected_client_outcome_is_marked_not_real(self):
        client = _CannedClient()
        with serve(safe_handler()) as base:
            outcome = _reproduce(
                ReproductionEngine(client, allow_internal=True),
                sqli_finding(f"{base}/search"),
                base,
            )
        # The canned client answers "vulnerable" without the target saying so.
        assert outcome["reproduced"] is True
        assert outcome["evidence"]["real_http"] is False
        assert _promote(outcome)["status"] != "CONFIRMED"

    def test_the_promoter_refuses_an_explicitly_mocked_reproduction(self):
        with serve(vulnerable_sqli_handler()) as base:
            outcome = _reproduce(_engine(), sqli_finding(f"{base}/search"), base)

        assert outcome["reproduced"] is True
        promoted = _promote(outcome, real_http=False)
        assert promoted["status"] != "CONFIRMED"
        assert promoted["verification"] == "NEEDS_REVIEW"

    def test_a_forged_real_http_claim_cannot_override_injected_evidence(self):
        """The engine's evidence stamp outranks a caller's real_http=True."""
        client = _CannedClient()
        with serve(safe_handler()) as base:
            finding = sqli_finding(f"{base}/search")
            outcome = _reproduce(
                ReproductionEngine(client, allow_internal=True), finding, base
            )
        assert outcome["evidence"]["real_http"] is False

        # The caller asserts real HTTP traffic, and even fabricates everything
        # else a confirmation needs. The captured evidence still says the run
        # used an injected client, so it cannot confirm.
        promoted = promote_finding(
            {**finding, "evidence": dict(outcome["evidence"])},
            0.9,
            outcome["reproduced"],
            control_refs=outcome.get("control_refs") or (),
            evidence_refs=["evidence/request.txt"],
            contract=SQLI_CONTRACT,
            verifier_version=outcome.get("verifier_version", ""),
            real_http=True,
        )
        assert promoted["status"] != "CONFIRMED"

    @pytest.mark.parametrize("missing", ["omitted", "none"])
    def test_missing_real_http_provenance_cannot_confirm(self, missing):
        """No attestation at all fails closed, not open."""
        kwargs = {} if missing == "omitted" else {"real_http": None}
        promoted = promote_finding(
            {"id": "f-legacy", "type": "SQL_INJECTION", "confidence": 0.2},
            0.95,
            True,
            evidence_refs=["evidence/request.txt"],
            contract=SQLI_CONTRACT,
            verifier_version=SQLI_CONTRACT.verifier_version,
            **kwargs,
        )

        assert promoted["status"] == "PENDING"
        assert promoted["proof_status"] == ProofStatus.REPRODUCED.value

    def test_legacy_proof_metadata_cannot_create_a_confirmed_finding(self):
        """A pre-attestation proof shape is preserved but never (re)confirmed."""
        from database.verification_provenance import (
            guard_persisted_status,
            verifier_provenance_error,
        )

        legacy = {
            "proof_status": "reproduced",
            "proof_evidence_refs": ["evidence/old-request.txt"],
            "verification": {"verified": True},
        }
        error = verifier_provenance_error(legacy, source_tool="finding_verifier")
        assert error is not None
        assert "real-HTTP" in error
        assert guard_persisted_status("CONFIRMED", legacy) == "PENDING"

        promoted = promote_finding(
            {"id": "f-legacy", "type": "SQL_INJECTION", "confidence": 0.2,
             "evidence": dict(legacy)},
            0.95,
            True,
            evidence_refs=["evidence/old-request.txt"],
            contract=SQLI_CONTRACT,
            verifier_version=SQLI_CONTRACT.verifier_version,
        )
        # No attestation was supplied and the legacy evidence has none, so the
        # complete contract alone cannot confirm it.
        assert promoted["status"] == "PENDING"
        # The historical evidence is kept, not erased.
        assert promoted["evidence"]["proof_evidence_refs"] == ["evidence/old-request.txt"]

    def test_fabricated_verifier_metadata_without_a_contract_cannot_confirm(self):
        forged = {
            "id": "f-forged",
            "type": "SQL_INJECTION",
            "confidence": 0.99,
            "evidence": {
                "proof_status": "reproduced",
                "verification": {"verified": True},
                "verifier_id": SQLI_CONTRACT.verifier_id,
                "verifier_version": SQLI_CONTRACT.verifier_version,
            },
        }
        promoted = promote_finding(
            forged,
            0.99,
            True,
            evidence_refs=["evidence/fabricated.har"],
            contract=None,
            verifier_version=SQLI_CONTRACT.verifier_version,
            real_http=True,
        )
        assert promoted["status"] != "CONFIRMED"

    def test_allow_internal_is_ignored_outside_a_test_environment(self, monkeypatch):
        monkeypatch.delenv("ARGUS_VERIFICATION_TEST_ENV", raising=False)
        engine = ReproductionEngine(allow_internal=True)
        assert engine._allow_internal is False


# ── 3. An unverified finding cannot bypass a reporting path ─────────


class TestNoPathBypassesTheGate:
    def test_the_report_gate_drops_a_finding_without_a_poc(self):
        from tools.verification.submission_gate import (
            GateDecision,
            evaluate_submission,
        )

        finding = {
            "id": "f-report",
            "type": "SQL_INJECTION",
            "severity": "HIGH",
            "confidence": 0.95,
            "impact": "data loss",
            "in_scope": True,
            "request": "GET / HTTP/1.1",
            "response": "HTTP/1.1 200 OK",
            "proof_status": "suspected",
        }
        result = evaluate_submission(finding, require_reproduction=True)

        assert result.decision is not GateDecision.SUBMIT

    def test_local_auto_verify_does_not_turn_a_blocked_check_into_a_negative(
        self,
    ):
        """A blocked verification is persisted as blocked, never as REJECTED."""
        from cli._local_mode import _auto_verify_findings

        class _Repo:
            def __init__(self):
                self.written: list[dict] = []
                self.finding = {
                    "id": "f-local",
                    "type": "sqli",
                    "severity": "HIGH",
                    "endpoint": "http://example.test/x",
                    "confidence": 0.3,
                    "evidence": {},
                    "source_tool": "nuclei",
                }

            def get_findings_by_engagement(self, engagement_id, limit=1000):
                return [self.finding], 1

            def create_finding(self, **kwargs):
                self.written.append(kwargs)

        repo = _Repo()

        async def _blocked(_finding, engagement_id=""):
            finding = dict(_finding)
            finding["verification"] = {
                "verified": False,
                "confidence": "low",
                "proof_status": "blocked",
                "completed": False,
                "blocked": True,
                "blocked_reason": "not in authorized scope",
                "real_http": True,
            }
            return finding

        import tools.finding_verifier as verifier_module

        original = verifier_module.verify_finding
        verifier_module.verify_finding = _blocked
        try:
            _auto_verify_findings(repo, "eng-local")
        finally:
            verifier_module.verify_finding = original

        assert repo.written, "the verified finding should still be persisted"
        assert repo.written[0]["status"] != "REJECTED"
        assert repo.written[0]["status"] == "PENDING"
        # The block reason survives, so the row says why nothing was established.
        assert (
            repo.written[0]["evidence"]["proof_blocked_reason"]
            == "not in authorized scope"
        )
        assert repo.written[0]["evidence"]["proof_status"] == "blocked"

    def test_local_auto_verify_requires_the_authoritative_persisted_row(self, monkeypatch):
        """F-03: verify_finding persists first; CONFIRMED requires that row."""
        from cli._local_mode import _auto_verify_findings
        from tools.verification.contracts import resolve_contract

        contract = resolve_contract("sqli", implementation="python")
        assert contract is not None

        class _Repo:
            def __init__(self):
                self.written: list[dict] = []
                self.finding = {
                    "id": "f-local-proof",
                    "type": "sqli",
                    "severity": "HIGH",
                    "endpoint": "http://example.test/x?id=1",
                    "confidence": 0.3,
                    "evidence": {},
                    "source_tool": "nuclei",
                }

            def get_findings_by_engagement(self, engagement_id, limit=1000):
                return [self.finding], 1

            def create_finding(self, **kwargs):
                self.written.append(kwargs)

        payload = {
            "verified": True,
            "confidence": "high",
            "proof_status": "reproduced",
            "completed": True,
            "real_http": True,
            "reproduced": True,
            "evidence_refs": ["evidence/local/poc.json"],
            "control_refs": ["evidence/local/control.json"],
            "verifier_version": contract.verifier_version,
            "verification_result_id": "vr-local-1",
        }

        async def _verified(_finding, engagement_id=""):
            finding = dict(_finding)
            finding["verification"] = dict(payload)
            return finding

        import tools.finding_verifier as verifier_module

        original = verifier_module.verify_finding
        verifier_module.verify_finding = _verified
        authoritative_row = {
            "id": "vr-local-1",
            "engagement_id": "eng-local",
            "finding_id": "f-local-proof",
            "proof_status": "reproduced",
            "reproduced": True,
            "supported": True,
            "completed": True,
            "blocked_reason": "",
            "contract_id": contract.contract_id,
            "contract_version": contract.version,
            "verifier_id": contract.verifier_id,
            "verifier_version": contract.verifier_version,
            "evidence": {
                "real_http": True,
                "proof_status": "reproduced",
                "contract_id": contract.contract_id,
                "contract_version": contract.version,
                "verifier_id": contract.verifier_id,
                "verifier_version": contract.verifier_version,
                "reproduced": True,
            },
            "authorization_context": {"authorized": True},
            "created_at": "2026-12-01T00:00:00+00:00",
            "evidence_refs": ["evidence/local/poc.json"],
            "control_refs": ["evidence/local/control.json"],
            "artifacts": [],
        }
        monkeypatch.setattr(
            "spec.verification_authority.load_verification_record",
            lambda _result_id: authoritative_row,
        )
        try:
            _auto_verify_findings(_Repo(), "eng-local")
            # Without a persisted row id the same payload must stay PENDING.
            repo_missing = _Repo()
            payload.pop("verification_result_id")
            _auto_verify_findings(repo_missing, "eng-local")
        finally:
            verifier_module.verify_finding = original

        # Re-run the success case with the id restored for the CONFIRMED check.
        payload["verification_result_id"] = "vr-local-1"
        repo_ok = _Repo()
        verifier_module.verify_finding = _verified
        try:
            _auto_verify_findings(repo_ok, "eng-local")
        finally:
            verifier_module.verify_finding = original

        assert repo_ok.written[0]["status"] == "CONFIRMED"
        assert repo_ok.written[0]["evidence"]["verification_result_id"] == "vr-local-1"
        assert repo_missing.written[0]["status"] == "PENDING"


# ── 4 & 5. Source interactions: caller controls and downstream mitigation ──


def _write(root, relative: str, content: str):
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def _source_finding(path: str, line: int, **overrides) -> dict:
    finding = {
        "id": "f-src",
        "type": "CODE_VULNERABILITY",
        "severity": "HIGH",
        "endpoint": f"file:{path}:{line}",
        "evidence": {"file": path, "line": line, "rule": "argus.sqli"},
        "confidence": 0.6,
        "source_tool": "semgrep",
    }
    finding.update(overrides)
    return finding


class TestSourceInteractionTracing:
    def test_a_callers_authorization_check_is_considered(self, tmp_path):
        _write(
            tmp_path,
            "app/views.py",
            "def run_query(cursor, user_input):\n"
            "    return cursor.execute('SELECT * FROM t WHERE id = ' + user_input)\n",
        )
        _write(
            tmp_path,
            "app/routes.py",
            "def get_record(request, cursor):\n"
            "    user = authenticate(request)\n"
            "    if not authorize(user, 'record:read'):\n"
            "        raise PermissionError('denied')\n"
            "    return run_query(cursor, request.args['id'])\n",
        )
        finding = _source_finding("app/views.py", 2, function="run_query")

        context = analyze_source_finding(finding, str(tmp_path))

        assert context["interaction_traceable"] is True
        callers = [
            item for item in context["interactions"]
            if item["relationship"] == "caller"
        ]
        assert callers, "get_record calls run_query and must be found"
        assert any(
            item["control"] in ("authentication", "authorization")
            for item in callers
        ), callers

    def test_a_downstream_mitigation_prevents_confirmation(self, tmp_path):
        _write(
            tmp_path,
            "app/views.py",
            "def handle(raw):\n"
            "    return execute(raw)\n",
        )
        _write(
            tmp_path,
            "app/db.py",
            "def execute(raw):\n"
            "    safe = validate_input(raw)\n"
            "    return run_parameterized(safe)\n",
        )
        finding = _source_finding("app/views.py", 2, function="handle")

        context = analyze_source_finding(finding, str(tmp_path))

        assert context["mitigated"] is True
        assert "validation" in context["mitigation_control"]
        promoted = _promote(
            {"reproduced": True, "control_refs": ["control:x"], "evidence": {}},
            repo_proof=context,
        )
        assert promoted["status"] != "CONFIRMED"

    def test_missing_checkout_is_incomplete_analysis_not_a_review(self):
        finding = _source_finding("app/views.py", 2, function="handle")

        context = analyze_source_finding(finding, "/nonexistent/checkout")

        assert context["interaction_traceable"] is False
        assert context["analysis_complete"] is False
        assert any("checkout" in item for item in context["limitations"])
        promoted = _promote(
            {"reproduced": True, "control_refs": ["control:x"], "evidence": {}},
            repo_proof=context,
        )
        assert promoted["status"] != "CONFIRMED"


class TestInteractionTraceabilityIsDecidedByTheTrace:
    """Locating a function is not a trace: only found relationships count."""

    def test_an_isolated_function_is_not_traceable(self, tmp_path):
        _write(
            tmp_path,
            "app/isolated.py",
            "def lonely(x):\n"
            "    total = 0\n"
            "    total += x\n"
            "    return total\n",
        )
        finding = _source_finding("app/isolated.py", 1, function="lonely")

        context = analyze_source_finding(finding, str(tmp_path))

        assert context["function"]["name"] == "lonely"
        assert context["interaction_traceable"] is False
        assert context["analysis_complete"] is False
        assert any("isolated" in item or "in isolation" in item
                   for item in context["limitations"])

    def test_a_real_caller_makes_it_traceable(self, tmp_path):
        _write(tmp_path, "app/util.py", "def helper(raw):\n    return raw\n")
        _write(tmp_path, "app/main.py", "def caller():\n    return helper('x')\n")
        finding = _source_finding("app/util.py", 1, function="helper")

        context = analyze_source_finding(finding, str(tmp_path))

        assert context["interaction_traceable"] is True
        assert any(
            item["relationship"] == "caller" for item in context["interactions"]
        )

    def test_a_relevant_callee_makes_it_traceable(self, tmp_path):
        _write(
            tmp_path,
            "app/views.py",
            "def handle(raw):\n    return execute(raw)\n",
        )
        _write(
            tmp_path,
            "app/db.py",
            "def execute(raw):\n    return raw\n",
        )
        finding = _source_finding("app/views.py", 1, function="handle")

        context = analyze_source_finding(finding, str(tmp_path))

        assert context["interaction_traceable"] is True
        assert any(
            item["relationship"] == "callee"
            and item["function"] == "execute"
            for item in context["interactions"]
        )

    def test_a_framework_registered_entry_point_is_recognized(self, tmp_path):
        _write(
            tmp_path,
            "app/routes.py",
            "from flask import Flask\n"
            "app = Flask(__name__)\n"
            "\n"
            "@app.route('/users')\n"
            "def list_users():\n"
            "    return 'ok'\n",
        )
        finding = _source_finding("app/routes.py", 5, function="list_users")

        context = analyze_source_finding(finding, str(tmp_path))

        assert context["interaction_traceable"] is True
        assert context["entry_point"], "the route registration must be recorded"

    def test_an_unrecognized_external_entry_point_remains_incomplete(self, tmp_path):
        _write(
            tmp_path,
            "app/dispatch.py",
            "@exotic_registry(priority=3)\n"
            "def exotic_handler(event):\n"
            "    return event\n",
        )
        finding = _source_finding("app/dispatch.py", 2, function="exotic_handler")

        context = analyze_source_finding(finding, str(tmp_path))

        assert context["entry_point"] == ""
        assert context["interaction_traceable"] is False
        assert context["analysis_complete"] is False
        assert context["limitations"]

    def test_an_incomplete_trace_cannot_promote_to_confirmed(self, tmp_path):
        _write(tmp_path, "app/isolated.py", "def lonely(x):\n    return x\n")
        finding = _source_finding("app/isolated.py", 1, function="lonely")

        context = analyze_source_finding(finding, str(tmp_path))
        promoted = _promote(
            {"reproduced": True, "control_refs": ["control:x"], "evidence": {}},
            repo_proof=context,
        )

        assert promoted["status"] != "CONFIRMED"
        assert promoted["verification"] == "NEEDS_REVIEW"

    def test_mitigation_detection_still_works_with_the_trace(self, tmp_path):
        _write(
            tmp_path,
            "app/views.py",
            "def handle(raw):\n    return execute(raw)\n",
        )
        _write(
            tmp_path,
            "app/db.py",
            "def execute(raw):\n"
            "    safe = validate_input(raw)\n"
            "    return run_parameterized(safe)\n",
        )
        finding = _source_finding("app/views.py", 1, function="handle")

        context = analyze_source_finding(finding, str(tmp_path))

        assert context["interaction_traceable"] is True
        assert context["mitigated"] is True
        assert "validation" in context["mitigation_control"]


# ── 6, 7 & 8. Git history ───────────────────────────────────────────


def _git_repo(root) -> None:
    def git(*args):
        subprocess.run(
            ["git", *args],
            cwd=root,
            check=True,
            capture_output=True,
            text=True,
        )

    git("init", "-q")
    git("config", "user.email", "argus@example.test")
    git("config", "user.name", "Argus Test")


def _commit(root, message: str) -> None:
    subprocess.run(["git", "add", "-A"], cwd=root, check=True)
    subprocess.run(
        ["git", "commit", "-q", "-m", message], cwd=root, check=True
    )


class TestGitHistoryInvestigation:
    def test_a_previously_fixed_issue_is_identified(self, tmp_path):
        _git_repo(tmp_path)
        _write(tmp_path, "app/query.py", "def query(raw):\n    return raw\n")
        _commit(tmp_path, "feat: add query endpoint")
        _write(
            tmp_path,
            "app/query.py",
            "def query(raw):\n    return sanitize(raw)\n",
        )
        _commit(tmp_path, "fix: SQL injection in query endpoint")

        history = investigate_history(tmp_path, "app/query.py", 2)

        assert history.available is True
        assert history.fix_commits, history.to_dict()
        assert "still present" in history.conclusion

    def test_a_reverted_security_fix_is_identified(self, tmp_path):
        _git_repo(tmp_path)
        _write(tmp_path, "app/query.py", "def query(raw):\n    return raw\n")
        _commit(tmp_path, "feat: add query endpoint")
        _write(
            tmp_path,
            "app/query.py",
            "def query(raw):\n    return sanitize(raw)\n",
        )
        _commit(tmp_path, "fix: XSS escaping in query endpoint")
        fix_sha = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=tmp_path,
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
        _write(tmp_path, "app/query.py", "def query(raw):\n    return raw\n")
        _commit(
            tmp_path,
            f'Revert "fix: XSS escaping in query endpoint"\n\n'
            f"This reverts commit {fix_sha}.",
        )

        history = investigate_history(tmp_path, "app/query.py", 2)

        assert history.reverted_fix is not None, history.to_dict()
        assert history.reverted_fix["fix_commit"] == fix_sha
        assert history.conclusion == "a security fix for this file was reverted"

    def test_missing_repository_is_not_a_successful_review(self):
        history = investigate_history(None, "app/query.py", 2)

        assert history.available is False
        assert "unavailable" in history.limitation
        assert history.conclusion == "unknown"


class TestRepoScanIntegration:
    def test_repo_scan_findings_carry_source_context(self, tmp_path, monkeypatch):
        """The hook runs while the checkout exists and records its conclusions."""
        from orchestrator_pkg.repo_scan import _enrich_source_findings

        _git_repo(tmp_path)
        _write(
            tmp_path,
            "app/views.py",
            "def view(request, raw):\n"
            "    return run_query(raw)\n",
        )
        _commit(tmp_path, "feat: add view")
        findings = [
            _source_finding("app/views.py", 2, function="view"),
            {"id": "f-http", "type": "SQL_INJECTION", "endpoint": "http://x/"},
        ]

        _enrich_source_findings(findings, str(tmp_path), history_mode="extreme")

        source = findings[0]["evidence"]["source_context"]
        assert source["function"]["name"] == "view"
        assert source["history"]["available"] is True
        # HTTP findings are reproduced, not traced.
        assert "source_context" not in findings[1].get("evidence", {})

    def test_a_failed_analysis_is_recorded_not_dropped(self, tmp_path):
        from orchestrator_pkg.repo_scan import _enrich_source_findings

        findings = [_source_finding("missing/file.py", 3, function="nope")]

        _enrich_source_findings(findings, str(tmp_path), history_mode="extreme")

        context = findings[0]["evidence"]["source_context"]
        assert context["analysis_complete"] is False
        assert context["limitations"]

    def test_a_shallow_checkout_discloses_its_limitation(self, tmp_path):
        origin = tmp_path / "origin"
        origin.mkdir()
        _git_repo(origin)
        _write(origin, "app/query.py", "def query(raw):\n    return raw\n")
        _commit(origin, "feat: add query endpoint")

        clone = tmp_path / "clone"
        subprocess.run(
            ["git", "clone", "-q", "--depth", "1", str(origin), str(clone)],
            check=True,
            capture_output=True,
            text=True,
        )

        history = investigate_history(clone, "app/query.py", 2, mode="default")

        assert history.available is True
        assert history.limitation, "a shallow clone must be disclosed"
        assert "shallow" in history.limitation

    def test_an_incomplete_history_is_never_a_successful_investigation(
        self, tmp_path
    ):
        """A depth-limited checkout cannot conclude 'no fix commit was found'."""
        origin = tmp_path / "origin"
        origin.mkdir()
        _git_repo(origin)
        _write(origin, "app/query.py", "def query(raw):\n    return raw\n")
        _commit(origin, "feat: add query endpoint")
        _write(origin, "app/query.py", "def query(raw):\n    return sanitize(raw)\n")
        _commit(origin, "fix: SQL injection in query endpoint")

        clone = tmp_path / "clone"
        subprocess.run(
            ["git", "clone", "-q", "--depth", "1", str(origin), str(clone)],
            check=True,
            capture_output=True,
            text=True,
        )

        history = investigate_history(clone, "app/query.py", 2, mode="default")

        assert history.limitation
        assert history.conclusion.startswith("history is incomplete")
        assert "no prior fix/security commit" not in history.conclusion

        context = analyze_source_finding(
            _source_finding("app/query.py", 2, function="query"),
            str(clone),
            history_mode="default",
        )
        assert context["analysis_complete"] is False

    def test_an_untracked_file_has_no_successful_history(self, tmp_path):
        _git_repo(tmp_path)
        _write(tmp_path, "app/tracked.py", "def f():\n    return 1\n")
        _commit(tmp_path, "feat: tracked file")
        _write(tmp_path, "app/untracked.py", "def g():\n    return 2\n")

        history = investigate_history(tmp_path, "app/untracked.py", 2)

        assert history.available is False
        assert "not tracked" in history.limitation
        assert history.conclusion == "unknown"


class TestRealHttpProvenanceIsEnforcedAtPersistence:
    """The same rule at both finding stores and at the graph boundary."""

    LEGACY = {
        "proof_status": "reproduced",
        "proof_evidence_refs": ["evidence/old-request.txt"],
        "verification_contract_id": SQLI_CONTRACT.contract_id,
        "verification_contract_version": SQLI_CONTRACT.version,
        "verifier_id": SQLI_CONTRACT.verifier_id,
        "verifier_version": SQLI_CONTRACT.verifier_version,
        "verification_timestamp": "2026-12-03T00:00:00+00:00",
    }

    def test_sqlite_rejects_a_confirmation_without_real_http_provenance(self, tmp_path):
        from database.sqlite_backend import SQLiteFindingRepo

        repo = SQLiteFindingRepo(str(tmp_path / "findings.db"))
        try:
            repo.create_finding(
                engagement_id="eng-1",
                finding_type="SQL_INJECTION",
                severity="HIGH",
                endpoint="http://target/search",
                evidence=dict(self.LEGACY),
                confidence=0.9,
                source_tool="verification_agent",
                status="CONFIRMED",
            )
            row = repo.get_findings_by_engagement("eng-1")[0][0]
            assert row["status"] == "PENDING"

            # The same row with the attestation keeps its confirmation.
            repo.create_finding(
                engagement_id="eng-1",
                finding_type="SQL_INJECTION",
                severity="HIGH",
                endpoint="http://target/other",
                evidence={**self.LEGACY, "real_http": True},
                confidence=0.9,
                source_tool="verification_agent",
                status="CONFIRMED",
            )
            rows = repo.get_findings_by_engagement("eng-1")[0]
            by_endpoint = {r["endpoint"]: r["status"] for r in rows}
            assert by_endpoint["http://target/other"] == "CONFIRMED"
        finally:
            repo.close()

    def test_postgres_rejects_a_confirmation_without_real_http_provenance(
        self, pg_dsn
    ):
        import uuid

        from database.connection import db_cursor
        from database.repositories.finding_repository import FindingRepository
        from tests.continuity_support import active_dsn

        engagement = str(uuid.uuid4())
        with active_dsn(pg_dsn):
            with db_cursor() as cursor:
                cursor.execute(
                    "INSERT INTO engagements (id, target, target_url, status) "
                    "VALUES (%s, %s, %s, 'running')",
                    (engagement, "http://lab.local", "http://lab.local"),
                )
            try:
                repo = FindingRepository()
                for endpoint, evidence in (
                    ("http://target/legacy", dict(self.LEGACY)),
                    ("http://target/attested", {**self.LEGACY, "real_http": True}),
                ):
                    repo.create_finding(
                        engagement_id=engagement,
                        finding_type="SQL_INJECTION",
                        severity="HIGH",
                        endpoint=endpoint,
                        evidence=evidence,
                        confidence=0.9,
                        source_tool="verification_agent",
                        status="CONFIRMED",
                    )
                rows = repo.get_findings_by_engagement(engagement, limit=10)[0]
                by_endpoint = {r["endpoint"]: r["status"] for r in rows}
                assert by_endpoint["http://target/legacy"] == "PENDING"
                assert by_endpoint["http://target/attested"] == "CONFIRMED"
            finally:
                with db_cursor() as cursor:
                    cursor.execute(
                        "DELETE FROM findings WHERE engagement_id = %s",
                        (engagement,),
                    )
                    cursor.execute(
                        "DELETE FROM engagements WHERE id = %s", (engagement,)
                    )


class TestHistoricalFindings:
    def test_a_previously_confirmed_issue_can_be_shown_fixed_with_its_audit_trail(
        self, tmp_path
    ):
        """The fix gate, not the sticky findings row, carries the latest retest."""
        from cli.cmd.verify import _decide
        from runtime.fix_gate import (
            FixBaseline,
            FixObservation,
            FixOutcome,
            RemediationClaim,
        )
        from runtime.fix_gate_store import SQLiteFixGateStore

        claim_time = datetime(2026, 12, 9, tzinfo=UTC)
        baseline = FixBaseline(
            attempt_id="finding:f-1",
            contract_id=SQLI_CONTRACT.contract_id,
            contract_version=SQLI_CONTRACT.version,
            reproduced_at=claim_time - timedelta(days=1),
            evidence_refs=("evidence/request.txt",),
        )
        claim = RemediationClaim(
            engagement_id="eng-1",
            finding_id="f-1",
            issue="SQL_INJECTION",
            corrective_action="parameterized query",
            claimed_at=claim_time,
            claimed_by="argus verify",
        )
        retest = FixObservation(
            observation_id="obs-fixed",
            observed_at=claim_time + timedelta(minutes=5),
            proof_status="not_reproduced",
            reproduced=False,
            completed=True,
            contract_id=SQLI_CONTRACT.contract_id,
            contract_version=SQLI_CONTRACT.version,
            verifier_id=SQLI_CONTRACT.verifier_id,
            verifier_version=SQLI_CONTRACT.verifier_version,
            # A completed negative must carry what the re-execution captured,
            # or the gate cannot tell it from a silent attempt.
            evidence_refs=("evidence/retest-response.json",),
        )

        store = SQLiteFixGateStore(str(tmp_path / "remediation.db"))
        try:
            decision = _decide(store, claim=claim, baseline=baseline, observation=retest)
            assert decision.outcome is FixOutcome.FIXED

            # The history is append-only: the original reproduced baseline and
            # the retest that overturned it are both still readable.
            stored = store.latest_claim("eng-1", "f-1")
            assert stored is not None
            assert stored.baseline is not None
            assert stored.baseline.evidence_refs == ("evidence/request.txt",)
            observations = store.observations(stored.claim_id)
            assert [o.proof_status for o in observations] == ["not_reproduced"]
            history = store.history("eng-1", "f-1")
            assert history
        finally:
            store.close()

    def test_the_findings_upsert_keeps_confirmed_but_the_gate_holds_the_retest(
        self, tmp_path
    ):
        """The sticky row is why the latest retest must be read from the gate."""
        from database.sqlite_backend import SQLiteFindingRepo

        repo = SQLiteFindingRepo(str(tmp_path / "findings.db"))
        try:
            evidence = {
                "proof_status": "reproduced",
                "proof_evidence_refs": ["evidence/request.txt"],
                "verification_contract_id": SQLI_CONTRACT.contract_id,
                "verification_contract_version": SQLI_CONTRACT.version,
                "verifier_id": SQLI_CONTRACT.verifier_id,
                "verifier_version": SQLI_CONTRACT.verifier_version,
                "verification_timestamp": "2026-12-08T00:00:00+00:00",
                "real_http": True,
            }
            repo.create_finding(
                engagement_id="eng-1",
                finding_type="SQL_INJECTION",
                severity="HIGH",
                endpoint="http://target/search",
                evidence=evidence,
                confidence=0.9,
                source_tool="nuclei",
                status="CONFIRMED",
            )
            rows = repo.get_findings_by_engagement("eng-1")[0]
            assert rows[0]["status"] == "CONFIRMED"

            # A later retest verdict arrives on the same row.
            repo.create_finding(
                engagement_id="eng-1",
                finding_type="SQL_INJECTION",
                severity="HIGH",
                endpoint="http://target/search",
                evidence={**evidence, "remediation_verification": {"status": "FIXED"}},
                confidence=0.15,
                source_tool="nuclei",
                status="PENDING",
            )
            reloaded = repo.get_findings_by_engagement("eng-1")[0][0]
            # Documented behaviour: the row keeps its terminal status ...
            assert reloaded["status"] == "CONFIRMED"
            # ... so the retest survives only in the evidence and in the
            # append-only fix-gate history.
            assert reloaded["evidence"]["remediation_verification"]["status"] == "FIXED"
        finally:
            repo.close()

