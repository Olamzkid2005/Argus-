"""Phase 5 v1 assessment metrics: fixture-row tests.

Every case seeds rows into the real schema and reads them through the module.
No engagement is scanned: the value of these tests is the contract, not a scan.
Two cases use a recording cursor instead of PostgreSQL: one for a malformed
``reproduced`` row (the DB CHECK refuses to store it) and one to prove the module
issues only SELECT statements.

Skipped when no PostgreSQL is reachable; ``pg_dsn`` starts an ephemeral cluster.
"""

from __future__ import annotations

import uuid
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta

import psycopg2
import pytest

from database.migrations.runner import run_migrations
from metrics.assessment_metrics import compute_assessment_metrics
from tests.continuity_support import active_dsn

pytestmark = [pytest.mark.integration, pytest.mark.requires_db]

TARGET_PREFIX = "metrics-test"
NULL_TOOL_PREFIX = "metrics-test-null"

VALID_PROVENANCE = {
    "contract_id": "sql-injection-differential-response",
    "contract_version": "1",
    "verifier_id": "finding_verifier.sqli_differential",
    "verifier_version": "1",
}


class _Seed:
    """Seed rows for one test module and remove exactly those rows after."""

    def __init__(self, dsn: str) -> None:
        self.conn = psycopg2.connect(dsn, connect_timeout=5)
        self.conn.autocommit = True
        self.engagement_ids: list[str] = []

    def close(self) -> None:
        if self.engagement_ids:
            with self.conn.cursor() as cursor:
                cursor.execute(
                    "DELETE FROM verification_results "
                    "WHERE engagement_id = ANY(%s::text[])",
                    (self.engagement_ids,),
                )
                cursor.execute(
                    "DELETE FROM findings WHERE engagement_id = ANY(%s::uuid[])",
                    (self.engagement_ids,),
                )
                cursor.execute(
                    "DELETE FROM tool_metrics WHERE engagement_id = ANY(%s::uuid[])",
                    (self.engagement_ids,),
                )
                cursor.execute(
                    "DELETE FROM engagement_budget_usage "
                    "WHERE engagement_id = ANY(%s::uuid[])",
                    (self.engagement_ids,),
                )
                cursor.execute(
                    "DELETE FROM engagements WHERE id = ANY(%s::uuid[])",
                    (self.engagement_ids,),
                )
        with self.conn.cursor() as cursor:
            cursor.execute(
                "DELETE FROM tool_metrics "
                "WHERE engagement_id IS NULL AND tool_name LIKE %s",
                (f"{NULL_TOOL_PREFIX}%",),
            )
        self.conn.close()

    def engagement(
        self,
        *,
        started_at: datetime | None = None,
        completed_at: datetime | None = None,
    ) -> str:
        """Insert an engagement and return its UUID."""
        engagement_id = str(uuid.uuid4())
        with self.conn.cursor() as cursor:
            cursor.execute(
                "INSERT INTO engagements "
                "(id, target, status, started_at, completed_at) "
                "VALUES (%s, %s, 'RUNNING', %s, %s)",
                (
                    engagement_id,
                    f"{TARGET_PREFIX}-{engagement_id[:8]}",
                    started_at,
                    completed_at,
                ),
            )
        self.engagement_ids.append(engagement_id)
        return engagement_id

    def finding(
        self,
        engagement_id: str,
        *,
        endpoint: str | None = None,
        status: str = "PENDING",
    ) -> str:
        """Insert a finding and return its UUID.

        The default endpoint is unique per row: the dedup key includes it, and
        five findings on one endpoint would collapse into one row.
        """
        finding_id = str(uuid.uuid4())
        if endpoint is None:
            endpoint = f"https://api.example.test/search/{finding_id[:8]}"
        with self.conn.cursor() as cursor:
            cursor.execute(
                "INSERT INTO findings "
                "(id, engagement_id, type, title, severity, status, endpoint, "
                "evidence, source_tool) "
                "VALUES (%s, %s, 'SQL_INJECTION', 'test finding', 'HIGH', %s, "
                "%s, '{}'::jsonb, 'nuclei')",
                (finding_id, engagement_id, status, endpoint),
            )
        return finding_id

    def attempt(
        self,
        engagement_id: str,
        finding_id: str,
        proof_status: str,
        *,
        provenance: bool = True,
        created_at: datetime | None = None,
    ) -> None:
        """Insert one verification attempt with a distinct payload digest."""
        values = (
            VALID_PROVENANCE
            if provenance
            else {
                "contract_id": "",
                "contract_version": "",
                "verifier_id": "",
                "verifier_version": "",
            }
        )
        with self.conn.cursor() as cursor:
            cursor.execute(
                "INSERT INTO verification_results "
                "(engagement_id, finding_id, proof_status, contract_id, "
                "contract_version, verifier_id, verifier_version, "
                "payload_digest, created_at) "
                "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, COALESCE(%s, NOW()))",
                (
                    engagement_id,
                    finding_id,
                    proof_status,
                    values["contract_id"],
                    values["contract_version"],
                    values["verifier_id"],
                    values["verifier_version"],
                    uuid.uuid4().hex,
                    created_at,
                ),
            )

    def tool(
        self,
        engagement_id: str,
        tool_name: str,
        success: bool,
        *,
        created_at: datetime | None = None,
    ) -> None:
        """Insert one recorded tool execution, scoped to the engagement."""
        with self.conn.cursor() as cursor:
            cursor.execute(
                "INSERT INTO tool_metrics "
                "(tool_name, engagement_id, success, created_at) "
                "VALUES (%s, %s, %s, COALESCE(%s, NOW()))",
                (tool_name, engagement_id, success, created_at),
            )

    def unscoped_tool(self, *, created_at: datetime) -> None:
        """Insert a tool execution that names no engagement."""
        with self.conn.cursor() as cursor:
            cursor.execute(
                "INSERT INTO tool_metrics (tool_name, success, created_at) "
                "VALUES (%s, TRUE, %s)",
                (f"{NULL_TOOL_PREFIX}-{uuid.uuid4().hex[:8]}", created_at),
            )

    def budget(
        self,
        engagement_id: str,
        *,
        llm_calls: int = 0,
        llm_fallbacks: int = 0,
        input_tokens: int = 0,
        output_tokens: int = 0,
        cost_usd: float = 0.0,
        cost_known: bool = True,
    ) -> None:
        """Insert the engagement's cumulative budget row."""
        with self.conn.cursor() as cursor:
            cursor.execute(
                "INSERT INTO engagement_budget_usage "
                "(engagement_id, llm_calls, llm_fallbacks, input_tokens, "
                "output_tokens, cost_usd, cost_known) "
                "VALUES (%s, %s, %s, %s, %s, %s, %s)",
                (
                    engagement_id,
                    llm_calls,
                    llm_fallbacks,
                    input_tokens,
                    output_tokens,
                    cost_usd,
                    cost_known,
                ),
            )


@pytest.fixture(scope="module")
def database(pg_dsn):
    """Activate the test DSN for the module and migrate it once."""
    with active_dsn(pg_dsn):
        run_migrations()
        yield pg_dsn


@pytest.fixture(scope="module")
def seed(database, pg_dsn):
    """Rows created by this module, removed afterwards."""
    rows = _Seed(pg_dsn)
    yield rows
    rows.close()


class _RecordingFactory:
    """A cursor factory that returns fixed rows and records the statements."""

    def __init__(self) -> None:
        self.statements: list[str] = []

    def __call__(self, *args, **kwargs):
        outer = self

        class Cursor:
            def execute(self, sql, params=None):
                self.statement = " ".join(str(sql).split()).upper()
                outer.statements.append(self.statement)

            def fetchone(self):
                if "FROM ENGAGEMENTS" in self.statement:
                    return (None, None)
                if "ENGAGEMENT_ID IS NULL" in self.statement:
                    return (0,)
                if "FROM ENGAGEMENT_BUDGET_USAGE" in self.statement:
                    return None
                return None

            def fetchall(self):
                if "FROM FINDINGS" in self.statement:
                    return [("f-1", "https://a.test/x", "PENDING")]
                if "FROM VERIFICATION_RESULTS" in self.statement:
                    return [
                        (
                            "f-1",
                            "reproduced",
                            "",
                            "",
                            "",
                            "",
                            datetime.now(UTC),
                        )
                    ]
                return []

        @contextmanager
        def factory():
            yield Cursor()

        return factory()


class TestFindingPartition:
    def test_categories_are_exhaustive_and_disjoint(self, seed):
        engagement = seed.engagement()
        verified = seed.finding(engagement)
        seed.attempt(engagement, verified, "reproduced")
        rejected = seed.finding(engagement)
        seed.attempt(engagement, rejected, "not_reproduced")
        not_measured = seed.finding(engagement)
        seed.attempt(engagement, not_measured, "blocked")
        seed.finding(engagement)

        metrics = compute_assessment_metrics(engagement)

        part = metrics.findings
        assert (part.verified, part.rejected, part.not_measured, part.suspected) == (
            1,
            1,
            1,
            1,
        )
        assert part.total == 4
        assert (
            part.verified + part.rejected + part.not_measured + part.suspected
            == part.total
        )

    def test_a_reproduction_wins_over_a_later_negative(self, seed):
        engagement = seed.engagement()
        finding = seed.finding(engagement)
        seed.attempt(engagement, finding, "reproduced")
        seed.attempt(engagement, finding, "not_reproduced")

        part = compute_assessment_metrics(engagement).findings

        assert part.verified == 1
        assert part.rejected == 0

    def test_two_completed_negatives_are_rejected(self, seed):
        engagement = seed.engagement()
        finding = seed.finding(engagement)
        seed.attempt(engagement, finding, "not_reproduced")
        seed.attempt(engagement, finding, "not_reproduced")

        part = compute_assessment_metrics(engagement).findings

        assert part.rejected == 1
        assert part.not_measured == 0

    @pytest.mark.parametrize(
        "status", ["blocked", "unsupported", "inconclusive", "suspected"]
    )
    def test_a_non_negative_attempt_is_never_rejected(self, seed, status):
        engagement = seed.engagement()
        finding = seed.finding(engagement)
        seed.attempt(engagement, finding, status)

        part = compute_assessment_metrics(engagement).findings

        assert part.not_measured == 1
        assert part.rejected == 0

    def test_a_negative_beside_a_blocked_attempt_is_not_rejected(self, seed):
        engagement = seed.engagement()
        finding = seed.finding(engagement)
        seed.attempt(engagement, finding, "not_reproduced")
        seed.attempt(engagement, finding, "blocked")

        part = compute_assessment_metrics(engagement).findings

        assert part.rejected == 0
        assert part.not_measured == 1
        assert part.rejected_with_other_attempts == 1

    def test_no_attempt_is_suspected(self, seed):
        engagement = seed.engagement()
        seed.finding(engagement)

        part = compute_assessment_metrics(engagement).findings

        assert part.suspected == 1

    def test_a_confirmed_claim_without_an_attempt_is_suspected(self, seed):
        engagement = seed.engagement()
        seed.finding(engagement, status="CONFIRMED")

        part = compute_assessment_metrics(engagement).findings

        assert part.suspected == 1
        assert part.verified == 0
        assert part.claims_without_attempt == 1
        assert part.status_counts["CONFIRMED"] == 1

    def test_a_rejected_claim_without_an_attempt_is_not_a_rejection(self, seed):
        engagement = seed.engagement()
        seed.finding(engagement, status="REJECTED")

        part = compute_assessment_metrics(engagement).findings

        assert part.rejected == 0
        assert part.suspected == 1
        assert part.unverified_rejected_claims == 1

    def test_a_malformed_reproduced_row_is_refused(self):
        factory = _RecordingFactory()
        metrics = compute_assessment_metrics(
            "5f2b1a2e-0000-4000-8000-000000000001", cursor_factory=factory
        )

        part = metrics.findings
        assert part.verified == 0
        assert part.invalid_reproduced_attempts == 1
        assert part.not_measured == 1
        assert part.suspected == 0

    def test_an_orphan_attempt_is_counted_not_bucketed(self, seed):
        engagement = seed.engagement()
        seed.attempt(engagement, "", "blocked")
        seed.attempt(engagement, str(uuid.uuid4()), "not_reproduced")
        seed.finding(engagement)

        part = compute_assessment_metrics(engagement).findings

        assert part.orphan_attempts == 2
        assert part.total == 1
        assert (
            part.verified + part.rejected + part.not_measured + part.suspected
            == part.total
        )


class TestValidationAndBudget:
    def test_validation_excludes_non_negative_attempts(self, seed):
        engagement = seed.engagement()
        reproduced = seed.finding(engagement)
        seed.attempt(engagement, reproduced, "reproduced")
        negative = seed.finding(engagement)
        seed.attempt(engagement, negative, "not_reproduced")
        blocked = seed.finding(engagement)
        seed.attempt(engagement, blocked, "blocked")

        metrics = compute_assessment_metrics(engagement)

        assert metrics.validation_success_rate.value == pytest.approx(0.5)
        assert metrics.validation_success_rate.numerator == 1
        assert metrics.validation_success_rate.denominator == 2
        assert metrics.attempt_mix.counts["blocked"] == 1
        assert metrics.attempt_mix.share("blocked") == pytest.approx(1 / 3)

    def test_validation_is_unavailable_without_a_determinate_attempt(self, seed):
        engagement = seed.engagement()
        finding = seed.finding(engagement)
        seed.attempt(engagement, finding, "inconclusive")

        rate = compute_assessment_metrics(engagement).validation_success_rate

        assert rate.available is False
        assert rate.value is None
        assert rate.reason == "no_conclusive_attempts"

    def test_token_ratio_is_unavailable_without_a_verified_finding(self, seed):
        engagement = seed.engagement()
        seed.budget(engagement, llm_calls=2, input_tokens=600, output_tokens=400)

        ratio = compute_assessment_metrics(engagement).tokens_per_verified_finding

        assert ratio.available is False
        assert ratio.value is None
        assert ratio.reason == "no_verified_findings"
        assert ratio.label == "aggregate_engagement_tokens_per_verified_finding"

    def test_token_ratio_is_an_aggregate_engagement_value(self, seed):
        engagement = seed.engagement()
        finding = seed.finding(engagement)
        seed.attempt(engagement, finding, "reproduced")
        seed.budget(engagement, llm_calls=2, input_tokens=600, output_tokens=400)

        ratio = compute_assessment_metrics(engagement).tokens_per_verified_finding

        assert ratio.available is True
        assert ratio.value == pytest.approx(1000.0)
        assert ratio.numerator == 1000
        assert ratio.denominator == 1
        assert ratio.label == "aggregate_engagement_tokens_per_verified_finding"
        assert "per-finding" not in ratio.label

    def test_fallback_rate_is_unavailable_without_a_budget_row(self, seed):
        engagement = seed.engagement()

        rate = compute_assessment_metrics(engagement).fallback_rate

        assert rate.available is False
        assert rate.reason == "no_budget_row"
        assert rate.value is None

    def test_fallback_rate_is_unavailable_without_llm_calls(self, seed):
        engagement = seed.engagement()
        seed.budget(engagement, llm_calls=0, llm_fallbacks=0)

        rate = compute_assessment_metrics(engagement).fallback_rate

        assert rate.available is False
        assert rate.reason == "no_llm_calls"

    def test_fallback_rate_uses_calls_as_the_denominator(self, seed):
        engagement = seed.engagement()
        seed.budget(engagement, llm_calls=4, llm_fallbacks=1)

        rate = compute_assessment_metrics(engagement).fallback_rate

        assert rate.value == pytest.approx(0.25)
        assert rate.numerator == 1
        assert rate.denominator == 4

    def test_unknown_cost_is_reported_as_a_lower_bound(self, seed):
        engagement = seed.engagement()
        seed.budget(
            engagement,
            llm_calls=1,
            input_tokens=10,
            cost_usd=0.5,
            cost_known=False,
        )

        metrics = compute_assessment_metrics(engagement)

        assert metrics.cost_usd.value == pytest.approx(0.5)
        assert metrics.cost_usd.complete is False
        assert metrics.cost_usd.reason == "cost_unknown_lower_bound"
        assert metrics.tokens.value == 10


class TestToolHealth:
    def test_tool_success_rate_excludes_and_counts_unscoped_rows(self, seed):
        engagement = seed.engagement(
            started_at=datetime.now(UTC) - timedelta(minutes=5)
        )
        seed.tool(engagement, "nuclei", True)
        seed.tool(engagement, "nuclei", False)
        seed.tool(engagement, "ffuf", True)
        inside = datetime.now(UTC) - timedelta(seconds=30)
        seed.unscoped_tool(created_at=inside)
        seed.unscoped_tool(created_at=inside - timedelta(days=2))

        metrics = compute_assessment_metrics(engagement)

        by_name = {row.tool_name: row for row in metrics.tools.rows}
        assert by_name["nuclei"].executions == 2
        assert by_name["nuclei"].successes == 1
        assert by_name["nuclei"].success_rate == pytest.approx(0.5)
        assert by_name["ffuf"].success_rate == pytest.approx(1.0)
        assert metrics.tools.unscoped.value == 1

    def test_tool_health_is_unavailable_without_rows(self, seed):
        engagement = seed.engagement()

        tools = compute_assessment_metrics(engagement).tools

        assert tools.available is False
        assert tools.reason == "no_tool_metric_rows"
        assert tools.rows == ()


class TestTimeToFirstVerified:
    def test_time_is_measured_from_execution_start(self, seed):
        started = datetime.now(UTC) - timedelta(seconds=120)
        engagement = seed.engagement(started_at=started)
        finding = seed.finding(engagement)
        seed.attempt(
            engagement,
            finding,
            "reproduced",
            created_at=datetime.now(UTC) - timedelta(seconds=60),
        )

        metric = compute_assessment_metrics(engagement).time_to_first_verified_seconds

        assert metric.available is True
        assert 55 <= metric.value <= 65
        assert metric.label == "engagement_time_to_first_verified"

    def test_time_is_unavailable_without_a_start(self, seed):
        engagement = seed.engagement(started_at=None)
        finding = seed.finding(engagement)
        seed.attempt(engagement, finding, "reproduced")

        metric = compute_assessment_metrics(engagement).time_to_first_verified_seconds

        assert metric.available is False
        assert metric.reason == "started_at_missing"

    def test_a_negative_duration_is_refused(self, seed):
        engagement = seed.engagement(
            started_at=datetime.now(UTC) + timedelta(seconds=60)
        )
        finding = seed.finding(engagement)
        seed.attempt(engagement, finding, "reproduced")

        metric = compute_assessment_metrics(engagement).time_to_first_verified_seconds

        assert metric.available is False
        assert metric.value is None
        assert metric.reason.startswith("inconsistent_clock:")

    def test_no_verified_finding_is_unavailable(self, seed):
        engagement = seed.engagement(started_at=datetime.now(UTC))

        metric = compute_assessment_metrics(engagement).time_to_first_verified_seconds

        assert metric.available is False
        assert metric.reason == "no_verified_finding"


class TestSurfaces:
    def test_findings_group_by_normalized_host(self, seed):
        engagement = seed.engagement()
        first = seed.finding(engagement, endpoint="https://API.Example.Test/a")
        seed.attempt(engagement, first, "reproduced")
        seed.finding(engagement, endpoint="https://api.example.test/b")
        seed.finding(engagement, endpoint="not a url")
        seed.finding(engagement, endpoint="")

        surfaces = compute_assessment_metrics(engagement).surfaces

        by_host = {row.host: row for row in surfaces.rows}
        assert by_host["api.example.test"].total == 2
        assert by_host["api.example.test"].verified == 1
        assert by_host["unparsed"].total == 2
        assert surfaces.available is True


class TestScopeAndAvailability:
    def test_repeated_computation_is_identical(self, seed):
        engagement = seed.engagement()
        finding = seed.finding(engagement)
        seed.attempt(engagement, finding, "reproduced")
        seed.budget(engagement, llm_calls=2, llm_fallbacks=1)

        first = compute_assessment_metrics(engagement)
        second = compute_assessment_metrics(engagement)

        assert first == second

    def test_a_second_engagement_never_leaks_in(self, seed):
        first = seed.engagement()
        verified = seed.finding(first)
        seed.attempt(first, verified, "reproduced")
        seed.budget(first, llm_calls=1, input_tokens=100)
        second = seed.engagement()
        seed.finding(second)

        one = compute_assessment_metrics(first)
        two = compute_assessment_metrics(second)

        assert (one.findings.verified, one.findings.suspected) == (1, 0)
        assert (two.findings.verified, two.findings.suspected) == (0, 1)
        assert two.tokens.available is False
        assert two.tokens.reason == "no_budget_row"

    def test_local_mode_is_unavailable_not_zero(self, seed):
        engagement = seed.engagement()
        finding = seed.finding(engagement)
        seed.attempt(engagement, finding, "reproduced")

        metrics = compute_assessment_metrics(engagement, local_mode=True)

        assert metrics.available is False
        assert metrics.reason == "local_mode_has_no_verification_results"
        assert metrics.findings.verified is None
        assert metrics.findings.total is None
        assert metrics.validation_success_rate.value is None
        assert metrics.validation_success_rate.available is False
        assert metrics.attempt_mix.available is False
        assert metrics.surfaces.rows == ()
        assert metrics.surfaces.available is False
        assert metrics.tools.rows == ()
        assert metrics.tools.available is False
        assert metrics.tokens.value is None
        assert metrics.cost_usd.value is None
        assert metrics.fallback_rate.value is None
        assert metrics.tokens_per_verified_finding.value is None
        assert metrics.time_to_first_verified_seconds.value is None
        assert metrics.unscoped_tool_metric_rows.value is None
        assert metrics.verification_scope == "agent_path"
        assert "VerificationAgent" in metrics.verification_scope_note

    def test_an_empty_engagement_is_available_with_zero_findings(self, seed):
        engagement = seed.engagement()

        metrics = compute_assessment_metrics(engagement)

        assert metrics.available is True
        assert metrics.findings.available is True
        assert metrics.findings.total == 0
        assert metrics.findings.verified == 0
        assert metrics.findings.rejected == 0
        assert metrics.findings.not_measured == 0
        assert metrics.findings.suspected == 0
        assert metrics.findings.claims_without_attempt == 0
        assert metrics.findings.status_counts == {}
        assert metrics.surfaces.rows == ()
        assert metrics.surfaces.available is True
        assert metrics.attempt_mix.available is False
        assert metrics.attempt_mix.reason == "no_attempts"
        assert metrics.tokens.available is False
        assert metrics.tokens.reason == "no_budget_row"

    def test_an_unknown_engagement_is_unavailable(self, seed):
        metrics = compute_assessment_metrics(str(uuid.uuid4()))

        assert metrics.available is False
        assert metrics.reason == "engagement_not_found"
        assert metrics.findings.verified is None

    def test_a_local_engagement_id_is_unavailable(self):
        metrics = compute_assessment_metrics("ENG-mx4emgog-27")

        assert metrics.available is False
        assert metrics.reason == "engagement_id_not_uuid"

    def test_an_empty_engagement_id_is_unavailable(self):
        metrics = compute_assessment_metrics("")

        assert metrics.available is False
        assert metrics.reason == "engagement_id_missing"

    def test_deferred_metrics_are_named_not_guessed(self, seed):
        engagement = seed.engagement()

        deferred = compute_assessment_metrics(engagement).unsupported_metrics

        assert any(item.startswith("duplicate_finding_rate") for item in deferred)
        assert any(item.startswith("per_pass_metrics") for item in deferred)
        assert any(item.startswith("provider_model_breakdown") for item in deferred)
        assert any(item.startswith("per_finding_tokens") for item in deferred)

    def test_the_module_issues_only_select_statements(self):
        factory = _RecordingFactory()
        compute_assessment_metrics(
            "5f2b1a2e-0000-4000-8000-000000000002",
            cursor_factory=factory,
        )

        assert factory.statements
        for statement in factory.statements:
            assert statement.startswith("SELECT"), statement
            for keyword in ("INSERT", "UPDATE", "DELETE", "UPSERT"):
                assert keyword not in statement, statement
