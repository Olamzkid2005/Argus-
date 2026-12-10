"""Experience and procedure identity for SPEC.

The audit found that environment identity ignored the access context and that
procedure identity collapsed materially different procedures sharing tool names
and an objective. These tests pin the corrected, deterministic behaviour.
"""

from __future__ import annotations

from spec.models import EnvironmentProfile, ExperienceRecord, ProcedureStep


def _procedure(**overrides) -> ExperienceRecord:
    values = {
        "category": "sqli",
        "objective": "confirm an injection in a search parameter",
        "tool_sequence": ["httpx", "sqlmap"],
        "steps": [
            ProcedureStep(stage="discover", tool="httpx", parameters={"path": "/search"}),
            ProcedureStep(
                stage="exploit",
                tool="sqlmap",
                parameters={"technique": "boolean"},
                expected_observation="a TRUE/FALSE length difference",
            ),
        ],
    }
    values.update(overrides)
    return ExperienceRecord(**values)


# ── Environment identity ─────────────────────────────────────────────


def test_equivalent_profiles_share_identity():
    left = EnvironmentProfile(
        platform="Linux",
        operating_system="Debian",
        privileges=["Network Access", "low-privilege user"],
        configuration_assumptions=["nginx 1.24"],
    )
    right = EnvironmentProfile(
        platform="linux",
        operating_system="debian",
        # Different order and case: the same environment.
        privileges=["low-privilege user", "network access"],
        configuration_assumptions=["nginx 1.24"],
    )
    assert left.identity() == right.identity()


def test_materially_different_profiles_differ():
    base = EnvironmentProfile(platform="linux", operating_system="debian")
    assert base.identity() != EnvironmentProfile(
        platform="linux", operating_system="debian", privileges=["root"]
    ).identity()
    assert base.identity() != EnvironmentProfile(
        platform="linux", operating_system="debian", initial_access="authenticated admin"
    ).identity()
    assert base.identity() != EnvironmentProfile(
        platform="linux",
        operating_system="debian",
        configuration_assumptions=["SELinux enforcing"],
    ).identity()


def test_privilege_context_is_part_of_identity():
    """A procedure that needs root is not the same environment as one that does not."""
    root = EnvironmentProfile(platform="linux", privileges=["root"])
    user = EnvironmentProfile(platform="linux", privileges=["www-data"])
    assert root.identity() != user.identity()


# ── Procedure identity ──────────────────────────────────────────────


def test_equivalent_procedures_share_digest():
    assert _procedure().procedure_digest() == _procedure().procedure_digest()


def test_parameter_difference_changes_digest():
    """Same tools and objective, different parameters: a different procedure."""
    base = _procedure()
    changed = _procedure(
        steps=[
            ProcedureStep(stage="discover", tool="httpx", parameters={"path": "/search"}),
            ProcedureStep(
                stage="exploit",
                tool="sqlmap",
                parameters={"technique": "time-based"},
                expected_observation="a TRUE/FALSE length difference",
            ),
        ]
    )
    assert base.procedure_digest() != changed.procedure_digest()


def test_expected_observation_changes_digest():
    base = _procedure()
    changed = _procedure(
        steps=[
            ProcedureStep(stage="discover", tool="httpx", parameters={"path": "/search"}),
            ProcedureStep(
                stage="exploit",
                tool="sqlmap",
                parameters={"technique": "boolean"},
                expected_observation="a reflected error message",
            ),
        ]
    )
    assert base.procedure_digest() != changed.procedure_digest()


def test_stage_difference_changes_digest():
    base = _procedure()
    changed = _procedure(
        steps=[
            ProcedureStep(stage="exploit", tool="httpx", parameters={"path": "/search"}),
            ProcedureStep(
                stage="discover",
                tool="sqlmap",
                parameters={"technique": "boolean"},
                expected_observation="a TRUE/FALSE length difference",
            ),
        ]
    )
    assert base.procedure_digest() != changed.procedure_digest()


def test_digest_is_redacted_and_target_independent():
    """A credential or host in a parameter changes nothing after redaction."""
    clean = _procedure(
        steps=[
            ProcedureStep(
                stage="auth",
                tool="curl",
                parameters={"url": "https://victim-a.example.com/login"},
            )
        ]
    )
    other_target = _procedure(
        steps=[
            ProcedureStep(
                stage="auth",
                tool="curl",
                parameters={"url": "https://victim-b.example.com/login"},
            )
        ]
    )
    assert clean.procedure_digest() == other_target.procedure_digest()

    with_secret = _procedure(
        steps=[
            ProcedureStep(
                stage="auth",
                tool="curl",
                parameters={"password": "hunter2"},
            )
        ]
    )
    # The secret is redacted inside the identity, so two different secrets are
    # the same parameter template.
    another_secret = _procedure(
        steps=[
            ProcedureStep(stage="auth", tool="curl", parameters={"password": "s3cret!"})
        ]
    )
    assert with_secret.procedure_digest() == another_secret.procedure_digest()
    # ... and a stored record never keeps the secret (sanitization is applied
    # before persistence, which is where the guarantee lives).
    from spec.redaction import sanitize_record_fields

    assert "hunter2" not in str(sanitize_record_fields(with_secret).to_dict())
