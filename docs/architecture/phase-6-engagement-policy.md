# Phase 6 — Engagement policy envelope

Status: **implemented** on `feat/phase-6-engagement-policy-envelope`.
Contract and code: `argus-workers/runtime/engagement_policy.py`.
Tests: `argus-workers/tests/test_engagement_policy.py` (contract) and
`argus-workers/tests/test_engagement_policy_enforcement.py` (seams) and
`tests/test_engagement_policy_retention.py` (cleanup paths).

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
| `authorize_target` | policy allowlists (`authorized_domains`/`authorized_ip_ranges`) narrow the scope decision; excluded hosts/CIDRs, ports, protocols; `allow_dns_resolution=false` restricts targets to literal IPs; an unreadable/unintelligible policy or a resolver failure denies |
| `tools/tool_runner` (buffered + streaming) | permitted **and** prohibited testing methods, expired policy, closed window, authentication state, and the rate-limit clamp — checked before egress and before a process exists |
| `AEEManager._check_scope` (workspace provisioning) | the same decision at the execution boundary, as a `PolicyViolation` |
| `AEEManager.execute_script` (**every dispatch**) | re-evaluates expiry, testing window, current authentication state and session age, target authorization and exclusions, and the method policy before each script runs; refuses an unparseable target instead of skipping it; refuses a script target the session was not provisioned with; takes the existing per-host rate slot and then re-checks the time-sensitive decisions immediately before dispatch, so a window or session that expired during the wait still stops the run; nothing is written and no backend starts when it refuses |
| `runtime/preflight` | `engagement_policy` check: invalid, unreadable or expired is an `ERROR` |
| `tools/web_scanner._validate_redirect_chain` | `allow_redirects=false` refuses every hop, so the 3xx itself is what the caller keeps |
| `runtime/rate_limiter.apply_policy_clamp` | lowers the **existing** `PER_HOST_LIMITER`; never raises it and never adds a second counter. ToolRunner and the AEE script recheck both acquire a slot from that one limiter |
| `runtime/engagement_policy.load_authentication_state` | feeds the safe session snapshot (`context`, timing, `expired`) into the authentication rule — never a cookie, token or header |
| `detection/cve.enrich_findings` | `data_handling.external_transmission_allowed=false` sends nothing externally |
| `tasks/maintenance` (`cleanup_old_results`, `cleanup_checkpoints`, `cleanup_failed_engagements`) | retention windows, `cleanup_allowed`, `preserve_until` and `require_audit_record` govern every path that deletes evidence |

Every one of these can only refuse. Nothing in the policy layer can authorize a
target, enable a tool, raise a rate limit or shorten a retention period.

### Target authorization is narrowing only

`check_target()` runs on a target the scope validator has **already authorized**.
When a policy supplies `authorized_domains`/`authorized_ip_ranges`, the target must
match one of them: a broader engagement scope cannot override a narrower policy.
A bare host with no known port is refused under an `allowed_ports` restriction
rather than inheriting an implied port; a URL without an explicit port gets the
port its scheme implies (http 80, https 443, ftp 21). The same rule applies to
protocols: a bare hostname cannot satisfy an `allowed_protocols` restriction,
because no protocol is established (`target.protocol_unknown`). Omitting the
target allowlist is not a restriction; supplying it **empty** authorizes nothing
(`target.empty_policy_allowlist`).

### Authentication without credentials

The agent publishes its existing `EngagementAuthSessions` registry with
`register_auth_sessions()`. The policy evaluator reads only `identities()`,
`get()` and `IdentitySession.snapshot()` — identity and timing, never a
credential. A policy that requires authentication and finds no session refuses.
`max_session_minutes` is enforced as its own limit: an over-age session is
refused even when it carries no `expires_at`, and a session with no recorded start
time cannot prove its age and is refused too.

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

## Declared-but-unenforced fields are rejected, not ignored

A field that no runtime seam consults must not be accepted as if it were active.
`EngagementPolicy.from_dict()` **refuses** a restrictive value for:

| Field | Why it is refused |
|---|---|
| `data_handling.storage_allowed: false` | nothing intercepts evidence storage yet |
| `data_handling.reporting_allowed: false` | the exporter has no engagement context to consult |
| `data_handling.redaction_required: true` | no redaction pass exists over collected evidence |

`EngagementPolicy.enforcement_report()` returns the machine-readable status of
every v1 field (`enforced` / `unsupported`), so a caller can tell what a policy
actually governs instead of assuming.

## Deliberately not enforced yet

Stated plainly so the next increment is honest:

* **Windows are enforced per execution**, not per request inside a scan: a
  long-running tool that outlives its window is not interrupted mid-run.
* **`permitted_methods` is an allowlist at tool granularity only through authored
  registry data.** A tool whose categories the registry records must intersect the
  permitted set; an unclassified or unknown tool is refused (`method.unmapped_tool`),
  because an unmapped tool is not evidence that it is permitted. A prohibition-only
  policy still leaves unknown tools to the registry, approval and scope checks.
* **AEE scripts must be classifiable** while a method policy is active. The only
  accepted input is `ScriptRequest.tool_identity` — an identity supplied
  out-of-band by trusted dispatcher code that already knows which registered tool
  produced the script. `purpose` and the script's environment are authored by
  whoever wrote the script, so neither is treated as evidence: a script cannot
  name itself an approved tool. No identity, or an identity that is not in
  `tool_definitions.TOOLS`, is refused (`method.unclassified_script`).
* **`rate_limits.max_requests_per_engagement`** is validated and reported
  `unsupported`: only `requests_per_second` is enforced.
* **Rate limiting is `partial`, not universal.** `requests_per_second` is applied
  on the one `PER_HOST_LIMITER`. ToolRunner acquires a slot per tool dispatch and
  the AEE path acquires **one slot per script execution**; a script that names no
  target host is refused while a rate is declared. That bounds how often scripts
  and tools are *dispatched* — it does **not** bound the HTTP requests a single
  script makes internally, and no policy value claims otherwise. There is no
  second limiter and no per-request interception inside AEE scripts.
* **`targets.allow_redirects` is `partial`.** It is enforced in the web scanner's
  redirect-chain guard (`_validate_redirect_chain`). The browser engine and the
  verification HTTP guard follow their own scope-checked paths and do not consult
  this field, so it is a scanner-level guarantee, not a global one.
* **`data_handling.external_transmission_allowed` is `partial`.** It is enforced
  on CVE enrichment's outbound lookup. Model-provider calls and other
  integrations are not yet routed through the policy.
* **Sub-1 rates are rejected.** The limiter's window counts whole requests per
  second, so `requests_per_second: 0.5` is a validation error rather than a
  silent 1/s.
* **`data_handling.prohibited_data_classes`** is reported `unsupported`: there is
  no interception of collected request/response bodies, so only external
  transmission is enforced.
* **Retention protects; it does not accelerate.** A policy may keep evidence
  longer than a cleanup window; a policy cannot make an existing cleanup run
  sooner.
* **`require_audit_record` writes one audit row per engagement per cleanup run**
  before the delete, and refuses the delete when that row cannot be written.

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
