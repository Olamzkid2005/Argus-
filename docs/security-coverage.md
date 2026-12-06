# Security coverage: what Argus can test and what it actually tested

This guide is for operators and developers using the Phase 9 coverage
reporting. The design rationale is in
`docs/architecture/phase-9-security-coverage-taxonomy.md`.

Coverage answers four different questions and keeps the answers apart:

1. **Capability** — does Argus have a reviewed way to test this objective?
2. **Execution** — did a mapped tool actually run successfully?
3. **Evidence-backed** — is there a persisted artifact behind the result?
4. **Verified** — did a recorded verification reproduction with evidence succeed?

A tool being installed is only the first. A plan is not an execution, an exit
code is not evidence, and a finding status is not a verification.

## Commands

```bash
# What can Argus assess? No database required.
argus coverage --registry
argus coverage --registry --json
argus coverage --registry --markdown
argus coverage --registry --target-kind api

# What happened in one engagement?
argus coverage --engagement <engagement-id>
argus coverage --engagement <engagement-id> --json
argus coverage --engagement <engagement-id> --markdown > coverage.md
argus coverage --engagement <engagement-id> --target https://api.example.com

# CI gate: fail when assessable objectives were not assessed or lack evidence.
argus coverage --engagement <engagement-id> --fail-on-gaps
```

`--fail-on-gaps` follows that contract exactly: it exits non-zero when an
objective Argus *can* test (supported or partial capability) was not assessed,
or when its execution lacks the declared evidence. An objective with no
supported capability is reported as a capability limitation and does **not**
fail the gate — that would conflate "Argus cannot test this" with "this
target was not tested".

`--target` is used to infer applicability; when omitted the command reads the
engagement target, falling back to `web`. `--target-kind` (repeatable) overrides
inference. Supported kinds: `web`, `api`, `host`, `network`, `code`, `cloud`.

The agent can request the same report through the read-only `coverage_report`
tool (`engagement`, optional `run`, `target`, `format`).

## Recording why an objective was not assessed

Annotations are explanations, never coverage:

```bash
argus coverage --engagement <id> \
  --objective SESS.LIFECYCLE.CSRF \
  --state not_applicable \
  --reason "Target exposes no state-changing endpoints in scope" \
  --recorded-by analyst
```

Allowed states: `planned`, `blocked`, `not_applicable`, `inconclusive`.
`executed` and `verified` are rejected: those require evidence. Re-recording
the same objective and taxonomy version updates the existing row (idempotent).

## Reading the states

| State | Meaning | Counts as executed coverage? |
|---|---|---|
| `not_started` | nothing ran for the objective | no |
| `planned` | an operator declared it planned, nothing ran | no |
| `attempted` | a prerequisite ran, or verification was attempted, but the objective was not exercised | no |
| `executed` | a mapped tool succeeded; declared evidence is incomplete | yes |
| `partially_completed` | the objective ran and some but not all required evidence exists | yes |
| `verified` | a persisted reproduction with an auditable reference | yes |
| `blocked` | an operator declared it blocked, no successful run | no |
| `failed` | every mapped execution failed | no |
| `inconclusive` | declared inconclusive, or no outcome could be established | no |
| `not_applicable` | target kind does not apply, or an operator excluded it with a reason | excluded |

`verified` is terminal for that evidence: a later failed attempt does not revoke
a recorded proof.

## Reading the percentages

- **capability / in scope** — objectives Argus can fully test.
- **capability_including_partial / in scope** — also counts partial support.
- **execution / in scope** — of everything applicable, how much ran.
- **execution_of_assessable** — of what Argus can test, how much ran. This is
  the fair denominator for execution shortfall; publish it with the previous
  one, not instead of it.
- **evidence_backed / in scope** — how much has a persisted artifact.
- **verified / in scope** — how much has a reproduction with evidence.

The denominator excludes target-inapplicable objectives and explicit
`not_applicable` declarations. They stay separate in the report: the former are
`out_of_applicability`, the latter `not_applicable`, and the JSON carries both
counts under `denominators` (`target_kind_inapplicable` and
`operator_declared_not_applicable`). Objectives that are `planned` or
`unsupported` remain in scope and appear in the gap lists; that is why the
assessable sub-denominator exists. When the denominator is 0 the ratio is
`null`, not 0%.

There is deliberately **no overall security score**. A domain can have high
capability coverage and low execution or verified coverage; one number would
hide exactly that difference.

The gap lists are usually the most actionable part:

- `unsupported_capability` / `planned_capability` — Argus cannot test it;
- `unassessed` — Argus can test it, but did not in this engagement;
- `insufficient_evidence` — it ran, but no persisted artifact satisfies the
  objective's evidence requirement;
- `blocked` / `failed` / `inconclusive` — why an attempt did not produce a result;
- `not_applicable` / `out_of_applicability` — excluded, with the reason.

## What makes coverage evidence-backed

An objective declares required evidence kinds:

- `execution` — a successful `tool_metrics` row for a mapped tool. Discovery
  objectives need only this; the execution row is the artifact.
- `finding` — a persisted finding whose evidence object is non-empty, matched by
  a declared family, type or source-tool selector.
- `verification` — a `verification_results` row with `proof_status =
  'reproduced'` **and** a request/response or artifact reference.

A clean scan is an execution, not an evidence-backed negative: Argus does not
persist "no finding" artifacts for most scanners. Objectives that ask for a
finding get no credit from a clean exit code.

Verified coverage additionally requires the verification contract category to be
declared on the objective. Contract categories are validated against
`contracts/verification_contracts.json`.

## Adding a taxonomy objective

1. Add the objective under its category in
   `argus-workers/security_coverage/definitions/taxonomy.yaml`:

   ```yaml
   - id: WEB.INJECTION.LDAP_INJECTION
     name: LDAP injection
     description: Test LDAP-backed login and search parameters.
     status: planned            # supported only once a mapping exists
     applies_to: [web, api]
     required_capabilities: []
     evidence:
       - kind: execution
         required: true
     frameworks:
       - framework: owasp-wstg
         ref: WSTG-INPV-06
         relationship: equivalent
         confidence: high
   ```

2. Use a **new** id; never renumber or rename an existing one. To retire an
   objective, keep it and set `deprecated: true` with `replaced_by: <current id>`.
3. Bump `taxonomy_version` for any semantic change.
4. Run the validation tests:
   `pytest tests/test_security_coverage_taxonomy.py`.

## Mapping a tool or capability

Only map capabilities the tool actually declares in its Phase 8 YAML
(`argus-workers/tools/definitions/*.yaml`). Add a contribution to
`capability-mappings.yaml`:

```yaml
- objective: WEB.INJECTION.SQL_INJECTION
  capability: sqli_detection
  relationship: primary          # primary | contributing | supporting
  tools: [sqlmap]                # optional refinement of a broad capability
  tests: Error/boolean/time-based differentials.
  preconditions: [Injectable parameter reachable]
  target_kinds: [web, api]       # must be a subset of the objective's applies_to
  permissions: [none]
  evidence_types: [execution, finding, verification]
  limitations:
    - Boolean differentials can be confounded by dynamic content.
  reviewed_at: "2026-12-06"
```

Rules of thumb:

- `primary` only when the tool can independently exercise the objective.
- `contributing` for partial checks; the objective then reports `partial`
  capability, never full support.
- `supporting` for recon that feeds a test; it never counts as testing.
- State the limitation that makes the mapping narrower than the tool's marketing.
- Never mark a generic HTTP client as complete authentication coverage.
- The objective's `required_capabilities` must list every mapped capability.

Validation will reject unknown objectives/capabilities/tools, tools that do not
declare the capability, widened target kinds, missing provenance, or a supported
objective with no mapping.

## Known limitations to quote when reporting

- Browser proofs (BOLA, XSS, SSRF, privilege escalation) are not written to the
  Python verification ledger, so they cannot raise coverage to `verified` in
  this report.
- There is no assessment-run identity in the execution/finding/verification
  tables; `--run` scopes annotations only.
- Clean scans are executions, not evidence-backed negatives, because negative
  artifacts are not persisted.
- Local (SQLite) assessments have no coverage ledger; the command says so.
- Cloud applicability requires an explicit `--target-kind cloud`.
