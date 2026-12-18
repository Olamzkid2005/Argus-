# Phase 9 — Security Coverage Taxonomy

Status: **implemented on `feature/phase-9-security-coverage-taxonomy`** (base
`origin/master` `24ce0130`). This document is the design contract the
implementation is reviewed against.

## 0. The question this phase answers

Argus already knew which tools it had. That does not answer whether it can
assess authentication, authorization, input validation or any other security
area. Phase 9 adds a first-class, versioned taxonomy of **security objectives**
and a deterministic engine that measures three different things separately:

| Question | Source | Never derived from |
|---|---|---|
| Can Argus assess this objective? | taxonomy + reviewed capability mappings + tool registry | a tool merely existing |
| Did it actually run? | `tool_metrics` rows | a plan, a prompt or a tool name |
| Is the result evidence-backed? | persisted finding evidence / verification artifacts | a successful exit code alone |
| Was it verified? | `verification_results` with `reproduced` + an auditable reference | a finding status, confidence or LLM claim |

The four are reported as separate dimensions. There is no composite score.

## 1. Modules

```
argus-workers/security_coverage/
  definitions/
    taxonomy.yaml              # objectives, applicability, evidence requirements
    frameworks.yaml            # external frameworks, pinned versions, relationship vocabulary
    capability-mappings.yaml   # reviewed tool/capability -> objective contributions
  taxonomy.py                  # models, loader, validation, deprecation resolution
  capabilities.py              # Phase 8 registry view, mapping validation, availability
  evidence.py                  # immutable normalized evidence (no SQL, no clock)
  engine.py                    # deterministic per-objective evaluation
  aggregation.py               # denominators, domain/category rollups, gaps
  reporting.py                 # Markdown and terminal rendering
  repository.py                # read existing stores; annotation upsert
  service.py                   # assembly facade for CLI/report/planner
  planner.py                   # descriptive planner context (no authority)
  findings.py                  # finding -> objective attribution
  scope.py                     # conservative target-kind inference
```

Persistence is one additive migration:
`database/migrations/049_coverage_objective_states.sql`.

Interfaces:
`cli/cmd/coverage.py` (`argus coverage`), `tools/definitions/coverage_report.yaml`
plus `tools/scripts/coverage_report.py` (read-only MCP tool).

## 2. Taxonomy structure

```
Domain (RECON, WEB, API, AUTHN, SESS, AUTHZ, DATA, CRYPTO,
        CODE, NET, CLOUD, BIZ, MONITOR, AI)
  -> Category (e.g. WEB.INJECTION)
    -> Objective (e.g. WEB.INJECTION.SQL_INJECTION)
         applies_to            target kinds the objective is relevant to
         required_capabilities Phase 8 capability ids
         evidence              required persisted artifact kinds
         verification_categories contract categories that can verify it
         finding_families/types/sources  deterministic attribution selectors
         frameworks            external cross-references
         status                supported | planned | unsupported
```

Version 1.0.0 declares 59 objectives across 14 domains: 39 supported, 11
planned and 9 unsupported. Planned and unsupported objectives are represented
explicitly; they are never implied to be testable.

### 2.1 Stable identifiers

- An objective id is `DOMAIN.CATEGORY.OBJECTIVE`, upper case, dot separated.
- Ids are validated unique, deterministic and derived from no list position.
- The annotation table stores the id **and** the taxonomy version.
- Renaming a `name` is safe; changing an `id` is not.
- Retiring an objective sets `deprecated: true` and `replaced_by:`. The id stays
  resolvable through `Taxonomy.resolve()`, which returns the replacement and the
  chain followed. Cycles, dangling replacements and references to deprecated
  objectives are validation errors.

### 2.2 Versioning

`taxonomy.yaml` carries `taxonomy_version` (`MAJOR.MINOR.PATCH`) and
`capability-mappings.yaml` must declare the same version. Any semantic change
bumps it; a mismatch fails validation instead of silently applying reviewed
mappings to a different taxonomy. An annotation written against another version
is not applied at evaluation time and is reported as
`stale_taxonomy_annotation_ignored`.

## 3. External framework cross-references

`frameworks.yaml` registers each framework with a **pinned version**, kind,
URL, provenance and its own allowed relationship vocabulary. Frameworks are
cross-referenced from objectives; they are never merged into the taxonomy
hierarchy.

| Framework | Version | Kind | Relationship vocabulary |
|---|---|---|---|
| MITRE ATT&CK Enterprise | v20.1 | adversary-behavior | `related`, `detects` |
| OWASP WSTG | 4.2 | testing-guide | `equivalent`, `narrower`, `broader`, `related` |
| OWASP ASVS | 5.0.0 | verification-standard | `equivalent`, `narrower`, `broader`, `related` |
| OWASP API Security Top 10 | 2023 | risk-list | `equivalent`, `related` |
| OWASP Top 10 | 2021 | risk-list | `equivalent`, `related` |
| OWASP LLM Top 10 | 2023 | risk-list | `equivalent`, `related` |
| CWE | 5.0 | weakness-catalogue | `equivalent`, `narrower`, `broader`, `related` |

Deliberate choices:

- **ATT&CK is not a taxonomy.** No objective is grouped by tactic. ATT&CK
  entries are referenced with `related` or `detects` only, because a technique
  describes adversary behaviour rather than an assessment category.
- **ASVS references are chapter-level** (`V13`, not `V13.4.1`) with
  `confidence: medium`. Argus does not implement a whole chapter, so quoting a
  requirement number would overstate coverage.
- Only the subset of each framework that Argus actually relates to is
  referenced; no framework is imported wholesale.
- Provenance records the exact release and the review date (`2026-12-06`).
  Version bumps require re-checking the referenced ids.

## 4. Capability mapping

`capability-mappings.yaml` is the only source of tool-to-objective metadata.
Each contribution records: capability, relationship, optional tool refinement,
what it actually tests, preconditions, applicable target kinds, required
permissions/scope conditions, expected evidence types, limitations and review
date.

Relationship semantics:

| Relationship | Meaning | Can satisfy availability? |
|---|---|---|
| `primary` | the mapped tools can independently exercise the objective | yes |
| `contributing` | covers part of the objective; adds evidence only | no (objective becomes `partial`) |
| `supporting` | enables another check; never tests the objective | no |

Validation refuses to load a mapping when:

- the objective is unknown, deprecated, or not `supported`;
- the capability is not declared by any Phase 8 YAML tool;
- a listed tool does not exist, is unregistered or does not declare the
  capability;
- `target_kinds` is not a subset of the objective's `applies_to` (a mapping
  cannot widen applicability);
- permissions/evidence types are outside the declared vocabularies;
- a required capability has no mapping, or a mapped capability is not declared
  as required;
- a supported objective has no mapping;
- a planned/unsupported objective has a mapping;
- provenance (`source`, `reviewed_at`, `reviewed_by`, `method`) is missing.

A generic capability is narrowed with `tools:` and marked `contributing` when
its behaviour is broader than the objective. `web_scanner`, for example, is
never treated as complete XSS or authorization coverage.

**AI-assisted suggestions have no path into trust.** No code appends to the
mapping file, and no runtime component can invent a mapping.

## 5. Capability availability

Derived per objective from validated mappings plus the Phase 8 registry:

| State | Meaning |
|---|---|
| `supported` | at least one usable `primary` contribution |
| `partial` | only contributing/supporting mappings are usable, or every mapped tool is unavailable |
| `planned` | declared planned; Argus does not claim it |
| `unsupported` | declared unsupported |
| `unknown` | mapping resolution failed (defensive; a shipped supported objective cannot reach this without validation failing) |

Availability is injectable (`CoverageService.load(availability=...)`) so tests,
offline reporting and CI never depend on the machine's installed binaries.

## 6. Evidence model and coverage lifecycle

Normalised inputs (`evidence.py`) are built by `repository.load_evidence` from
existing tables only:

- `ToolExecution` from `tool_metrics`;
- `FindingRecord` from `findings`, with the canonical family from
  `models/finding_types.py`;
- `VerificationRecord` from `verification_results`, including evidence
  references and artifact paths;
- `CoverageAnnotation` from `coverage_objective_states`.

### 6.1 Execution states

`not_started`, `planned`, `attempted`, `executed`, `partially_completed`,
`verified`, `blocked`, `failed`, `inconclusive`, `not_applicable`.

Resolution order (deterministic, implemented in `engine._resolve_state`):

1. target kind does not intersect `applies_to` -> `not_applicable`;
2. explicit `not_applicable` annotation -> `not_applicable` (excluded);
3. verified reproduction -> `verified` (an earlier blocked/inconclusive
   annotation is reported as stale, never kept over proof);
4. `blocked` annotation and no objective-exercising success -> `blocked`;
5. `inconclusive` annotation -> `inconclusive`;
6. `planned` annotation and no execution/finding/verification -> `planned`;
7. no execution -> `not_started`;
8. attempts but no success -> `failed`; supporting-only success -> `attempted`;
9. success but incomplete evidence -> `executed` or `partially_completed`.

`ALLOWED_TRANSITIONS` in `engine.py` documents the permitted movement between
states. `verified` is terminal: a later failed attempt does not revoke a proof.

### 6.2 What counts for each dimension

- **Capability coverage** — derived availability, no assessment needed.
- **Execution coverage** — at least one successful execution of a tool mapped
  as `primary`/`contributing` for the objective.
- **Evidence-backed coverage** — every required evidence kind satisfied:
  - `execution` — a successful mapped execution;
  - `finding` — a persisted finding with a non-empty evidence object, matched by
    an explicit family/type/source selector;
  - `verification` — a `reproduced` attempt **with** an evidence reference or
    artifact path.

  Discovery objectives require only `execution`: the `tool_metrics` row is the
  artifact. Objectives that require a finding or verification get no credit for
  a clean exit code, because Argus does not persist negative scan artifacts.
- **Verified coverage** — a persisted `verification_results` row with
  `proof_status = 'reproduced'` and an auditable reference, whose contract
  category is declared on the objective. Python verifiers and the TypeScript
  browser verifier (through MCP `verification_record`) both write that row.
  Finding status alone (`CONFIRMED`, `VERIFIED`) is **not** counted; only the
  Python verification ledger is.

Findings are attributed only through the taxonomy's whitelist selectors.
Unknown findings are not attributed to anything, and unmatched verification
rows are counted as `unattributed_verifications` with a reason.

## 7. Aggregation and denominators

`aggregation.py` publishes six dimensions, each with numerator, denominator and
methodology text:

| Dimension | Denominator |
|---|---|
| `capability` | in scope |
| `capability_including_partial` | in scope |
| `execution` | in scope |
| `execution_of_assessable` | assessable (supported or partial) |
| `evidence_backed` | in scope |
| `verified` | in scope |

Definitions:

- **in scope** — `applies_to` matches the target kinds and no explicit
  `not_applicable` annotation. The primary denominator.
- **assessable** — in scope and capability `supported`/`partial`. Publishing
  execution against both denominators separates "cannot test" from "did not
  test".
- **out of applicability** — target kind mismatch; excluded and listed.
- **explicitly not applicable** — excluded and listed separately.

Counts are integers; ratios are rounded to four decimals and are `null` when
the denominator is 0 (never `0` or `NaN`). Objectives are counted once even if
several tools or duplicate events contributed. Aggregating several runs is a
set union: the strongest record per objective wins, never a sum.

No single score is produced. The JSON summary carries
`note: "Coverage is reported as separate dimensions..."`.

## 8. Persistence

Derived coverage is **not stored**. Folding it from existing rows on read means
a coverage number cannot disagree with the evidence behind it and duplicate or
contradictory derived records cannot exist.

Migration `049` adds only `coverage_objective_states`:

- one row per `(engagement_id, run_id, objective_id, taxonomy_version)`;
- `state` is limited to `planned | blocked | not_applicable | inconclusive`;
  `executed`/`verified` are rejected by both application and CHECK constraint;
- `reason` must be non-empty, so "not applicable" is distinguishable from
  "forgotten";
- `evidence_refs` must be a JSON array;
- the unique key makes recording idempotent (UPSERT).

Annotations are the only fact that cannot be derived from execution history.

## 9. Integration points

- **Planner** — `planner.build_planner_context` returns relevant, supported,
  partial, unsupported, planned, covered and outstanding objective ids plus
  `authorization.grants_execution = False`. It contains no commands, arguments,
  endpoints or scope grants. Taxonomy is descriptive intelligence, not an
  execution decision; no planner orchestration was changed.
- **Findings** — `findings.objectives_for_finding` maps a normalised finding to
  objectives without editing or reinterpreting the finding. Historical findings
  keep their `owasp_category`, `cwe_id` and evidence unchanged.
- **Evidence** — coverage records carry finding ids, evidence refs and artifact
  paths read from `verification_results`; no artifact is copied.
- **CLI** — `argus coverage --registry` (capability view) and
  `argus coverage --engagement <id>` with `--json`, `--markdown`,
  `--fail-on-gaps`, plus annotation recording.
- **MCP** — `coverage_report` is a read-only tool so the agent can query what
  was covered during an assessment. It is present in the Python execution
  registry and generated worker specs. The TypeScript planner's separate
  planning roster (`Argus-Tui/.../tool-definitions.yaml`) does not list it yet,
  the same intentional drift the registry checker reports for `list`; wiring
  it into planner selection belongs with that roster's own review.
- **Phase 5 metrics** — untouched. `metrics/assessment_metrics.py` and its tests
  are unchanged; coverage consumes the same stores but reports separate
  dimensions.
- **Phase 10** — verification compatibility is the contract category lookup and
  `reproduced` + artifact rule. No Phase 10 orchestration was implemented.

## 10. Security boundaries

The taxonomy is a classification and measurement layer, not an authorization
layer. It cannot:

- authorize a tool because it is mapped to an objective;
- widen target scope or applicability beyond `applies_to` + target kinds;
- relax engagement policy, approval or risk gates;
- change AEE execution authority;
- turn a planned action into an executed one;
- turn a failed/skipped tool into coverage;
- turn an LLM claim or finding status into verified coverage;
- add offensive capability to improve a percentage.

Regression tests assert these properties, including that annotation states are
explanation-only and that repository SQL never writes to findings,
tool_metrics or verification_results.

## 11. Known limitations

1. **Browser verification is persisted through the submission path.** BOLA/XSS,
   SSRF and privilege-escalation browser proofs are validated against the shared
   contract and written to `verification_results` through MCP
   `verification_record`, so TypeScript-contract objectives can reach
   `verified` when a persisted reproduced proof carries evidence references.
2. **No assessment-run identity.** `tool_metrics`, `findings` and
   `verification_results` have no run column. `run_id` scopes annotations only;
   time-window scoping is not implemented. This is reported as a limitation.
3. **Negative scan results are not persisted** for most scanners, so a clean
   execution is `executed` but not `evidence_backed` where the objective asks
   for a finding artifact. That is a deliberate, honest gap, not a bug.
4. **Local (SQLite) runs have no coverage ledger.** The command reports
   `local_mode_has_no_coverage_ledger` instead of zeros.
5. **Applicability is conservative.** A bare host is inferred as
   `web + host + network`; `cloud` requires an explicit `--target-kind cloud`.
   Inference is overridable and never authorizes a scan.
6. **Dashboard UI was not modified.** The JSON/Markdown summary is consumable by
   the existing reporting surfaces; wiring it into the TUI would depend on
   ongoing Phase 6/7 interface work.

## 12. Tests

`tests/test_security_coverage_{taxonomy,mappings,engine,aggregation,security,repository}.py`
cover taxonomy integrity and deprecation, mapping validation, all execution
states, denominators and gaps, security regressions, and the repository loader
through a recording cursor. `tests/security_coverage_support.py` supplies
deterministic fixtures with injected tool availability.
