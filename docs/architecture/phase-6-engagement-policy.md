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
| `deny_all` | nothing recorded at all — the legacy default | yes, when the engagement's existing scope authority authorizes the target; the policy layer adds no refusal |
| `invalid` | a policy exists but is malformed or an unsupported version | **no** — never reinterpreted as permissive, never silently replaced by the scope |
| `unavailable` | the record could not be read | no |

Results are cached in-process for `ARGUS_POLICY_CACHE_SECONDS` (default 30).
`clear_policy_cache()` exists for tests and for resumed runs.

## Enforcement points

| Seam | What it adds |
|---|---|
| `authorize_target` | policy allowlists (`authorized_domains`/`authorized_ip_ranges`) narrow the scope decision; excluded hosts/CIDRs, ports, protocols; `allow_dns_resolution=false` restricts targets to literal IPs; an unreadable/unintelligible policy or a resolver failure denies |
| `MCPServer.call_tool` | the shared pre-execution gate for every engagement-scoped MCP call, including Blitz (which calls `call_tool` directly) and the verification agent (through `orchestrator.mcp_run` → `MCPToolBridge`): permitted and prohibited methods, expired policy, closed window and authentication state are decided before the claim lookup, scope resolution or any subprocess |
| `tools/tool_runner` (buffered + streaming) | permitted **and** prohibited testing methods, expired policy, closed window, authentication state, and the rate-limit clamp — checked before egress and before a process exists |
| `AEEManager._check_scope` (workspace provisioning) | the same decision at the execution boundary, as a `PolicyViolation` |
| `AEEManager.execute_script` (**every dispatch**) | re-evaluates expiry, testing window, current authentication state and session age, target authorization and exclusions, and the method policy before each script runs; refuses an unparseable target instead of skipping it; refuses a script target the session was not provisioned with, comparing host **and** port **and** scheme; refuses a script whose literal URLs point outside the session's authorization or outside the policy; takes the existing per-host rate slot and then re-checks the time-sensitive decisions immediately before dispatch, so a window or session that expired during the wait still stops the run; nothing is written and no backend starts when it refuses |
| `runtime/preflight` | `engagement_policy` check: invalid, unreadable or expired is an `ERROR` |
| `tools/web_scanner._validate_redirect_chain` | `allow_redirects=false` refuses every hop, so the 3xx itself is what the caller keeps |
| `runtime/rate_limiter.apply_policy_clamp` | lowers the **existing** `PER_HOST_LIMITER`; never raises it and never adds a second counter. ToolRunner and the AEE script recheck both acquire a slot from that one limiter. This is a process-global safety floor: a stricter engagement can slow other engagements in the same worker process, but no policy can ever raise the rate or restore an earlier, looser one |
| `runtime/engagement_policy.load_authentication_state` | feeds the safe session snapshot (`context`, timing, `expired`) into the authentication rule — never a cookie, token or header |
| `detection/cve.enrich_findings` | `data_handling.external_transmission_allowed=false` sends nothing externally |
| `tasks/maintenance` (`cleanup_old_results`, `cleanup_checkpoints`, `cleanup_failed_engagements`) | retention windows, `cleanup_allowed`, `preserve_until` and `require_audit_record` govern every path that deletes evidence |

Every one of these can only refuse. Nothing in the policy layer can authorize a
target, enable a tool, raise a rate limit or shorten a retention period.

### `deny_all` is the legacy default, not a refusal

When nothing is recorded the resolver reports `deny_all`, and the policy layer
adds no decision: the engagement's existing scope authority still decides every
target, exactly as it did before Phase 6. This is deliberate backward
compatibility, not an accidental allow. A recorded policy that should refuse
everything expresses that with `targets: {allowlist_supplied: true}` (an explicit
empty allowlist) — which the policy layer does refuse — rather than by deleting
the policy and relying on `deny_all`.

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

### AEE target authorization is a complete comparison

The session's provisioned targets are the ceiling for anything a script does.
Three properties make that ceiling real:

* **An empty provisioned set is deny-all.** A session authorized for no targets
  cannot be widened by a script supplying its own; the comparison does not fall
  back to "no restriction" when the authority list is empty.
* **Host, port and scheme are compared, not just the host.** A grant for
  `https://example.com:8443` does not cover `https://example.com:22` or
  `http://example.com:8443`. A grant that names only a host constrains only the
  host — which is what a scope entry or a CIDR block actually states.
* **The script body is scanned, and refused on doubt.** Every statically
  identifiable URL must be inside the session's authorization *and* permitted by
  the policy (`check_target`, so ports and protocols apply). A URL the target
  parser cannot evaluate is a refusal, not a skip.

### What the AEE backend can and cannot enforce about egress

The restricted subprocess backend now has an enforced target-only boundary on
hosts that provide a confinement mechanism. On macOS the child runs under
`sandbox-exec` with all network operations denied; on Linux it runs under a
seccomp filter that denies `socket(2)`, `io_uring_setup(2)` and the x32 syscall
bit. The child never gets a network-capable socket API: it inherits a bounded
pool of pre-connected channels served by a parent-side broker.

`BackendCapabilities` reports the mechanism it actually has (`sandbox_exec`,
`seccomp`, or `unavailable`). The consequences are stated rather than hidden:

* Every CONNECT re-evaluates **current** authorization: the engagement policy
  is resolved uncached, so expiry, a closed testing window, a changed target or
  a revoked policy denies the next connection. There is no fallback to the
  decision captured at dispatch. A live tunnel is rechecked on an interval
  (`AEE_EGRESS_REVALIDATE_SECONDS`, default 5) and closed when authorization is
  no longer valid.
* The broker authorizes the **hostname** against the engagement scope and
  policy first, using the existing authority (`runtime.egress_authority`, which
  delegates to `tools.scope_validator` and the Phase 6 policy). The hostname
  grant authorizes the destination; the public addresses it resolves to do not
  need their own allowlist entries.
* The address set is then validated for safety: one DNS snapshot is taken per
  attempt, and **every** IPv4/IPv6 address in it is checked. Loopback, private
  and link-local addresses additionally require an explicit scope grant of
  that exact address **and** the `ARGUS_ALLOW_INTERNAL_TARGETS` opt-in; cloud
  metadata addresses are never granted. If any address in the set violates the
  policy, the whole set is rejected. The connection is pinned to an address
  from that exact snapshot, so a later DNS answer cannot redirect it.
* Each destination verdict is appended to the existing continuity journal
  **before it takes effect**: the allow decision is durable before the
  connection is dialed, and the observed result (with the actual peer address)
  is a separate record afterwards. The pre-connection decision never carries a
  connected peer. A deny is durable before the child receives `DENY`; when that
  write fails the connection is still refused, the failure is counted and the
  child's reason says the denial could not be journaled. A journal append
  failure on the allow path refuses the connection; it is not a silent allow.
  The event carries the engagement, execution, action, host, port, protocol,
  candidate address, verdict and a per-connection identity, never a credential
  or body.
* `NetworkPolicy.TARGET_ONLY_STATIC` (what the `http-testing` and
  `web-assessment` profiles use) keeps the literal-URL pre-dispatch scan and
  gains the broker boundary when a confinement mechanism exists. On a host with
  no mechanism it remains **static validation only**, and the capability report
  says `target_only_network_enforced: false`.
* `NetworkPolicy.TARGET_ONLY` is a requirement, not a label:
  `request_environment` refuses with `IsolationUnavailable` unless the backend
  reports enforced `target_only_network`. No shipped profile claims it.
* `NetworkPolicy.NONE` profiles are confined by the same sandbox/seccomp
  mechanism; a network namespace is used when the host can create one.

The remaining limits are explicit: the scheme is inferred from the port (a
CONNECT tunnel cannot inspect TLS content), the static URL scan cannot see a URL
assembled at runtime (the broker covers the connection, not the intent), and
filesystem and process isolation are not claimed. The child runs as the same OS
user; the sandbox is a network boundary, not a separate security principal.

### Strict egress and the per-path capability report

`ARGUS_STRICT_EGRESS=1` makes enforcement a requirement rather than an
aspiration: a network-capable execution needs both an enforceable boundary and
a durable audit sink, and is refused otherwise. There is no silent fallback to
static validation in strict mode.

`runtime/egress_report.py` states each path's real status with exactly one of
`ENFORCED`, `PARTIAL`, `STATIC_ONLY`, `UNSUPPORTED` or `FAILED`, and
`BackendCapabilities.details["egress_report"]` carries the summary. A path is
`ENFORCED` only when its boundary exists, its decision is durable, and a
bypass test exercises it. Today, on a host with a confinement mechanism:

* **AEE scripts** (`aee_script`): `ENFORCED` for connection-level policy. HTTPS
  tunnels are opaque, so the visibility is `connection_only`, not HTTP metadata.
  Each resolved candidate address is its own connection attempt with its own
  identity: a failed candidate records its failure and the next one starts a
  fresh lifecycle.
* **External scanners** (`external_scanners`): `PARTIAL`. The scanner process is
  not confined; only its arguments are inspected before launch. The invocation
  is recorded as a `tool_invocation` event (not a network request), and its
  visibility is `STATIC_ONLY`. In strict mode a tool whose required transports
  (from `runtime/egress_transports.py`) include raw TCP, UDP or DNS is refused,
  because an HTTP proxy cannot cover them.
* **First-party HTTP** (`first_party_http`): `PARTIAL`. Every hop is authorized
  by the same authority; the socket is pinned per request to the validated
  candidate through a thread-local pin (never a scheme-wide adapter), so
  concurrent origins cannot share a destination. The injected verification
  client is pinned only when it declares that capability, and is refused in
  strict mode otherwise.
* **Browser** (`browser`): `PARTIAL`. Playwright route interception plus a
  scope guard is not an OS-level network boundary, so a resolution race is
  possible; service workers are blocked and WebSocket handshakes are guarded,
  but strict mode refuses browser execution rather than accepting this as
  enforced egress.

Strict mode consults this same report through one gate (`strict_refuses_path`)
before a path does network work, so a path that is not `ENFORCED` is refused
rather than downgraded to static checks.

Direct `subprocess.run` launches in `tools/attack_surface/` are refused under
strict mode and otherwise remain unconfined; they are never represented as
enforced.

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
every v1 field (`enforced` / `partial` / `unsupported`) and
`enforcement_detail()` returns the same map with the enforcing seam and the exact
limit for each field. A caller can tell what a policy actually governs instead of
assuming:

* `enforced` — every dispatch path consults the field before the action starts.
* `partial` — a named subset of paths consults it, or the guarantee stops at
  dispatch (`targets.allow_redirects`, `rate_limits.requests_per_second`,
  `data_handling.external_transmission_allowed`).
* `unsupported` — no runtime seam consults it, and a restrictive value is refused
  at load time.

## Deliberately not enforced yet

Stated plainly so the next increment is honest:

* **Windows, expiry and authentication stop the next dispatch, not the running
  one.** Each is re-evaluated immediately before a tool or script starts
  (including after a rate-limit wait), but a long-running process that outlives
  its window, its expiry or its authentication session is not interrupted. The
  enforcement report says ``enforced`` for the field and states this limit in its
  note; it does not claim mid-run interruption.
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
* **No production path currently supplies a tool identity.** The public
  `aee_execute_script` tool runs arbitrary model-written Python and nothing in the
  request proves which registered tool produced it, so it passes an empty
  identity. The tool schema has no identity field, the registry rejects an unknown
  `tool_identity` parameter, and neither `purpose`, content nor environment is
  promoted. The consequence is deliberate: **under a method-restricted policy,
  generic generated Python is refused**. A future trusted internal dispatcher that
  generates a script *for* a registered tool should set the identity at the point
  where it knows the tool, never from model input.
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
