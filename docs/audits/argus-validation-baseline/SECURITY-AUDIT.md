# Argus — Security Audit

Defensive review only. Testing used loopback fixtures, synthetic data and the
existing test suites. No external target was contacted. No secret value is
reproduced in this report.

## 1. Scope and authorization

### Implemented

- `tools/effective_scope.py` resolves one authorization answer:
  1. the engagement's persisted `authorized_scope`;
  2. `authorization_unavailable` → deny-all (an unreadable record never falls
     back to a wider source);
  3. the operator environment allowlist (`ARGUS_SCOPE_MODE=allowlist`,
     `ARGUS_ALLOWED_TARGETS`);
  4. `ARGUS_ALLOW_UNSCOPED` development opt-in;
  5. deny-all.
- The resolved scope is fingerprinted (policy + domains + IP ranges) and a
  resumed run must match the saved reference.
- `ScopeValidator` handles exact host, one-label wildcard, CIDR, blocked
  targets, internal/metadata address policy, and the
  `ARGUS_ALLOW_INTERNAL_TARGETS` opt-in.
- A corrupt or unreadable persisted scope denies; `ARGUS_ALLOW_UNSCOPED` cannot
  reopen it.

### Observed

- `argus scope --check https://example.com --local` → **OUT OF SCOPE**,
  source `deny_all`.
- `argus scope --check http://127.0.0.1:8080 --local` → **OUT OF SCOPE**
  ("internal target requires the internal-target opt-in and an explicit scope
  entry").
- With `ARGUS_ALLOW_INTERNAL_TARGETS=1`, `argus assess --local` executed against
  `http://127.0.0.1:8080`. The run then produced findings on ports 5432 and 6379
  of the same host.
- **Inconsistency found:** the read-only `scope` view reported deny-all for the
  same environment in which `assess` ran. The assessment path puts the target
  into `job["scope"]` (`cli/_local_mode.py` → `orchestrator._apply_run_scope`),
  so it authorizes from the operator-supplied target, not from
  `resolve_effective_scope`. This is the authorization path an auditor sees as
  deny-all. It is recorded as DEF-005.

### Assessment

Scope enforcement at the tool layer is implemented and tested, including
fail-closed handling and internal-target policy. The CLI execution path is not
proven to use the same resolved authority as the `scope` command.

**Status: PARTIALLY VERIFIED.**

## 2. Browser egress and isolation

### Implemented (macOS)

- `runtime/browser_egress.py` launches Chromium through a generated launcher
  under a Seatbelt profile that denies network operations except the loopback
  proxy port.
- Forced proxy (`--proxy-server`, `<loopback>` bypass, QUIC/DoH/AsyncDns
  disabled, host-resolver rules), dedicated `0700` profile, and a canary that
  only the proxy can satisfy.
- Attestation requires process identity (`ps` command line agrees), confined
  probe, canary traffic, engagement/scope binding, live proxy, and an
  operational continuity journal.
- `verifyBrowserEgress` re-checks the live `/attest` response before navigation.
- Per-slot isolation: one supervisor, proxy, token, profile and policy per slot;
  policy version and expiry; revocation; capacity with queue/reject.
- Process-identity checks and a watchdog that kills the browser process group
  when the supervisor dies.

### Observed (macOS)

The real-Chromium suite ran on this host:

- **13 passed, 0 failed** across 2 files (`browser-egress`).
- Covered: attestation of a running boundary; in-scope navigation through the
  proxy; out-of-scope top-level navigation blocked; fetch/XHR/subresources
  contained; direct IP, loopback, private, IPv6 and metadata refused;
  WebSocket denied and journaled; form submission contained; redirect from an
  authorized origin cannot land out of scope; service-worker fetch contained;
  killed browser invalidates attestation; strict engine launches, navigates and
  refuses after stop; host-level operator grant.

This is direct behavioural evidence that the macOS boundary blocks the tested
egress paths. It does not prove every path (DNS rebinding to an allowed name is
covered by authority tests, not this browser suite).

### Linux

- `runtime/browser_linux.py` uses a user + network namespace and an AF_UNIX
  relay. The renderer is **not** isolated (`--no-sandbox`), so the capability is
  reported `PARTIAL`; production engagement execution on Linux is refused
  unless the non-production `allowNetworkOnly` seam is used.
- **BLOCKED** in this audit: the host is macOS. Linux-only tests and CI were not
  executed.

### Assessment

**macOS: VERIFIED** for the tested containment paths.
**Linux: BLOCKED**, with a documented PARTIAL capability and a renderer
isolation gap.

## 3. DNS, IP and redirect handling

- `EgressAuthority.evaluate` takes one DNS snapshot, validates each address
  (metadata, private, loopback, allowed CIDR) and pins the resolved address for
  the connection. A rebinding answer is denied before dialling.
- IPv4 and IPv6 are handled by the same authority; the real-Chromium suite
  directly tests IPv6 and metadata refusals.
- Redirects are authorized per destination; the browser suite confirms an
  authorized origin cannot redirect out of scope.

**Status: VERIFIED** for the exercised paths (macOS proxy and tests), with the
caveat that only the local fixtures and suite were used.

## 4. Encryption and keys

- Engagement data at rest: AES-256-GCM per-engagement database and evidence
  files (`storage/encryption.ts`). The root index stays plaintext by design.
- Evidence authenticity: SHA-256 by default; HMAC-SHA256 when
  `ARGUS_EVIDENCE_HMAC_KEY` is set, with key ids and retained retired keys.
  HMAC proves the writer only to holders of the shared key; it is not a public
  signature and there is no append-only ledger.
- Settings: Fernet key resolved from `SETTINGS_ENCRYPTION_KEY`, else a
  persisted `0600` key file; resolution fails closed; conflicting sources stop
  `argus init`; an unreadable/malformed key is never replaced.
- Documented exposure: an active encrypted engagement creates a plaintext
  `.tmp-*.db`; cloud sync or filesystem snapshots can retain plaintext.
- Key location: macOS keychain or `~/.argus/.master-key.enc` on Linux; the
  operator must back it up offline.

**Status: PARTIALLY VERIFIED.** Unit tests pass in the TS suite; no encrypted
engagement was created end to end in this audit.

## 5. Tenant isolation and secrets

- SPEC resolves the tenant from the engagement record, never from the caller;
  reads without a resolvable tenant are refused (`cli spec stats` required
  `--engagement-id`).
- Graph tables carry `tenant_id`; migrations and indexes are checked in CI.
- Secret redaction exists for SPEC storage, prompts, chain output and
  continuity payloads.
- The local assessment's JSON and Markdown output contained no credential
  values. That is weak evidence: the run produced no evidence package and
  logged no request bodies.

**Status: PARTIALLY VERIFIED.**

## 6. Prompt injection and human approval

- Context boundaries and prompt sanitisation exist (`agent/context_boundary.py`,
  `_sanitize_for_llm`). No adversarial prompt-injection drill was performed.
- Human approval is implemented in the TS workflow/approval layer. In the TS
  integration run, the log showed `[approval] tool=masscan approved=true
  source=non-tty-approve — Auto-approved (non-TTY): phase was already
  approved`. This is expected for non-interactive execution but means an
  unattended run can proceed without a fresh operator decision.
- **Status: IMPLEMENTED — UNVERIFIED** for injection resistance;
  **PARTIALLY VERIFIED** for approval controls.

## 7. Platform-dependent restrictions

| Control | macOS | Linux |
|---|---|---|
| OS network boundary for Chromium | Seatbelt, network+renderer (`ENFORCED` when attested) | Network namespace, network-only (`PARTIAL`) |
| Renderer sandbox | Inherited Seatbelt profile | `--no-sandbox` (documented limitation) |
| Production browser execution | Allowed when attested | Refused unless non-production seam |
| Encryption key store | OS keychain | `~/.argus/.master-key.enc` |

## 8. Unresolved risks

1. Authorization view vs execution path disagreement for local CLI runs
   (DEF-005).
2. Evidence chain is not an append-only ledger; deletion/re-linking is not
   detectable by design.
3. Plaintext temporary engagement database during active sessions.
4. Non-TTY auto-approval can bypass a fresh human decision.
5. Prompt-injection resistance is asserted, not tested.
6. Linux browser isolation is network-only and not production-ready.
7. The controlled assessment marked a run complete while the LLM was
   unavailable; this is a correctness and trust problem (DEF-001).
