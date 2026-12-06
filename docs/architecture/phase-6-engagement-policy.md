# Phase 6 — Engagement policy envelope

Status: **implemented** on `feat/phase-6-engagement-policy-envelope`.
Contract and code: `argus-workers/runtime/engagement_policy.py`.
Tests: `argus-workers/tests/test_engagement_policy.py` (contract) and
`argus-workers/tests/test_engagement_policy_enforcement.py` (seams).

This note records the design decisions, not the whole architecture. The Phase 0
audit in [`source-integration-roadmap.md`](./source-integration-roadmap.md) stays
the inventory of record.

## The smallest correct change

Argus already had exactly one answer for each question the phase asks:

| Question | Existing authority (unchanged) |
|---|---|
| May this target be touched? | `tools/scope_validator.authorize_target` → `validate_target_scope`, `ScopeValidator`, `tools/effective_scope.resolve_effective_scope` |
| Where is authority stored? | `engagements.metadata->>'authorized_scope'` (PostgreSQL); the `ARGUS_SCOPE_MODE`/`ARGUS_ALLOWED_TARGETS` allowlist; `ARGUS_ALLOW_UNSCOPED` as an explicit development opt-in |
| May this process leave the host? | `tools/egress_policy.authorize_tool_egress` |
| May this task run at all? | `aee/manager.AEEManager._check_scope` plus the profile/isolation check |
| Is the environment usable? | `runtime/preflight.run_preflight` |
| What has this engagement spent? | `runtime/engagement_budget`, `runtime/rate_limiter` |
| Is this evidence authentic? | `Argus-Tui/.../evidence/{custody,integrity,signing}.ts` |

So Phase 6 adds **one** module that reads a policy document and answers
questions about it, and wires it into those same seams. It does not add a second
scope validator, a second policy engine, a second execution boundary or a
parallel authorization service, and it never decides a target is in scope — it
can only refuse a target the scope validator already authorized.

## Storage: no migration

The policy lives at `engagements.metadata->'engagement_policy'`, the JSONB column
that already holds `authorized_scope`. Adding a table would have meant a
migration, a compatibility path and a second place where authority lives, for no
gain. `schema_version` inside the document is the compatibility contract.

## Resolution order (fail-closed)

`resolve_engagement_policy(engagement_id)` returns a `ResolvedPolicy` whose
`source` names where the answer came from:

| Source | Meaning | May execute? |
|---|---|---|
| `engagement_record` | a valid v1 policy document | yes |
| `legacy_scope` | no policy recorded; derived from the engagement's own `authorized_scope` (targets only, nothing invented) | yes |
| `deny_all` | nothing recorded at all | no |
| `invalid` | a policy exists but is malformed or an unsupported version | **no** — never reinterpreted as permissive, never silently replaced by the scope |
| `unavailable` | the record could not be read | no |

Results are cached in-process for `ARGUS_POLICY_CACHE_SECONDS` (default 30).
`clear_policy_cache()` exists for tests and for resumed runs.

## Enforcement points

| Seam | What it adds |
|---|---|
| `authorize_target` | excluded hosts, CIDRs, ports and protocols; an unreadable/intelligible policy denies |
| `tools/tool_runner` (buffered + streaming) | prohibited testing method, expired policy, closed window — checked before egress and before a process exists |
| `AEEManager._check_scope` | the same decision at the execution boundary, as a `PolicyViolation` |
| `runtime/preflight` | `engagement_policy` check: invalid, unreadable or expired is an `ERROR` |
| `detection/cve.enrich_findings` | `data_handling.external_transmission_allowed=false` sends nothing to the CVE service |
| `tasks/maintenance.cleanup_old_results` | engagements whose policy preserves evidence are excluded from every retention delete |

Every one of these can only refuse. Nothing in the policy layer can authorize a
target, enable a tool, relax a rate limit or shorten a retention period.

## Method categories are matched against authored registry data

A permitted category never authorizes a tool. A prohibited category refuses a
tool only when the registry already records that tool in a matching category:

* `ToolDefinition.phases` (`recon`, `scanning`, `post_exploitation`, …)
* `ToolDefinition.exploit_categories` (`auth`, `cloud_metadata`,
  `credential_replay`, `internal_discovery`, `lateral_movement`,
  `post_exploitation`, `privilege_escalation`, `credential_disclosure`)

`EngagementPolicy.unenforced_categories()` reports any declared category that no
authored signal can enforce, so the coverage limit is stated rather than implied.
A category the policy names but the registry cannot place a tool in simply
matches nothing; it never becomes a false claim of enforcement.

## What the model cannot do

The policy is data read from the engagement record. An LLM can read it and
propose actions; it cannot write it, widen it, or bypass it:

* tool *arguments* never reach a policy decision — only the tool name does, and
  the name is looked up in the registry;
* extra keys in a document are ignored, never treated as grants;
* a tool call cannot select its own policy source;
* an unreadable or malformed policy denies rather than falling back;
* `FIXED`/status, severity and confidence are not inputs to any decision here.

## Deliberately not enforced yet

Stated plainly so the next increment is honest:

* **Testing windows are enforced per execution**, not per request inside a scan:
  a long-running tool that outlives its window is not interrupted mid-run.
* **`permitted_methods` restricts the category**, not individual tools: the
  13-category vocabulary maps to phases and exploit categories, which is coarser
  than a per-tool allowlist.
* **Rate limits are exposed, not applied**: `RateLimits.clamps()` returns only the
  values the policy declares, and the caller that owns the limiter
  (`runtime/rate_limiter`, `runtime/engagement_budget`) still applies them. Wiring
  the clamp into every limiter call site is follow-up work, kept out of this
  increment to avoid a second counter that could disagree with the existing one.
* **Data classification is enforced only where a deterministic seam exists**
  (external transmission). There is no interception of collected request/response
  bodies, so `prohibited_data_classes` is a contract for callers that know a
  data class, not a scanner over evidence.
* **Evidence retention protects cleanup**, and does not yet produce the audit
  record `require_audit_record` asks for.

## Verification

```
cd argus-workers
.venv/bin/python -m pytest tests/test_engagement_policy.py \
    tests/test_engagement_policy_enforcement.py -q
.venv/bin/python -m pytest tests/test_scope_validator.py tests/test_scope_integration.py \
    tests/test_execution_scope_authority.py tests/test_execution_boundary_integration.py -q
.venv/bin/python -m pytest tests/test_preflight.py tests/test_cve_enrichment.py \
    tests/test_skill_guidance.py -q
.venv/bin/python -m ruff check .
```

No PostgreSQL, Redis or Docker is required: every loader is injected in the tests,
and the audit write is best-effort with an in-log fallback in local mode.
