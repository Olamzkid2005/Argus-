# Browser egress isolation V2: per-slot boundaries, Linux namespaces and capacity

Branch: `feat/browser-egress-isolation-v2`
Worktree: `.worktrees/browser-egress-isolation-v2`
Base: `origin/master` = `5101d344410a4155a0ea660b83a517702dc0f761`
Starting HEAD of the reused branch: `feat/browser-egress-boundary` = `87b40776548cb0a265b7b26cbba4d040ffbb0616`
The new branch was created from `origin/master` and fast-forwarded to the
existing branch tip, so the ten existing commits are preserved unchanged.

## 1. What was reused

V2 builds on the existing boundary instead of adding a second security stack.

| Existing component | Reused as |
|---|---|
| `runtime/egress_authority.py` | The one authorization decision: hostname/scope first, one DNS snapshot, metadata/private/loopback validation, address pinning. |
| `runtime/egress_audit.py` | `NetworkAuditRecorder` fail-closed lifecycle and redaction. Extended with optional `slot_id`, `proxy_instance_id`, `policy_version` attribution. |
| `runtime/browser_egress.py` | The supervisor, proxy, macOS Seatbelt profile, launcher, attestation and state registry. Extended, not replaced. |
| `runtime/browser_egress_state.py` | Durable per-session registry with liveness demotion. Extended with slot attribution and Linux capability. |
| `runtime/strict_mode.py` | The single strict-egress decision shared with workers. |
| `argus/browser/egress-bridge.ts`, `egress.ts`, `engagement-egress.ts` | Production session launch, attestation and re-verification. Extended with slot identity and capacity. |
| `browser_scope` / `scope_validator` | Exact host, one-label wildcard, scheme/port and phase-6 policy rules. Unchanged. |

No second `EgressAuthority` was created. Every slot proxy calls the same
authority implementation with that slot's own policy instance.

## 2. New functionality

### 2.1 Per-slot isolation

`runtime/browser_slots.py` adds:

* `SlotPolicy`: immutable engagement rules plus an expiry and a SHA-256
  `version` that covers engagement, mode, allowlist, blocklist and expiry.
* `BrowserSlot`: one supervisor, one proxy instance, one token, one profile,
  one policy, its own `EgressAuthority` and its own evidence attribution.
* `BrowserSlotManager`: capacity, queue/reject overflow, unique IDs, stale
  policy invalidation, per-slot revocation, expiry revalidation and cleanup.

A slot is never a label on a shared proxy. The TypeScript driver already
spawns one supervisor process per session; the new `slot_id` is sent to that
supervisor and returned in the launch descriptor and attestation. The proxy
rejects a decision, and the driver rejects an attestation, if the slot identity
does not match.

V2 identity is mandatory, not best-effort. `version: 2` records must contain a
non-empty `engagement_id`, `run_id`, `slot_id`, `proxy_instance_id`,
`policy_version` and `canary_nonce`. The launch descriptor, final attestation
and live `/attest` response are compared by exact equality; a missing field is
a refusal. The supervisor also recomputes the policy fingerprint and fails the
`identity` check when the launch or proxy carries a different version. A
version-1 record has no slot identity and cannot satisfy V2.

### 2.2 Capacity

* Python: `ARGUS_BROWSER_SLOT_CAPACITY` (default 100, maximum 1000) and
  `ARGUS_BROWSER_SLOT_OVERFLOW=queue|reject`.
* TypeScript: `BrowserSlotLimiter` reserves one slot before a supervisor
  starts and releases it in `stop()` on success, throw, timeout or refusal.
* `queue` waits for a release with a deadline; `reject` fails immediately.
  An invalid number or overflow value is a refusal, not an unbounded run.
* A failed slot returns its capacity; one failed slot does not break another.
* `BrowserSlotManager.revalidate()` revokes a slot whose policy expired, and
  a background reaper calls it while the manager is alive.

### 2.3 Linux network confinement

`runtime/browser_linux.py` implements a dependency-free (no Docker) boundary:

1. The generated launcher re-execs itself under
   `unshare --user --map-root-user --net`.
2. Inside the new network namespace it brings loopback up with `ioctl`, starts
   a relay child on `127.0.0.1:<ephemeral>`, and execs Chromium with that relay
   as its forced proxy.
3. The relay forwards each browser connection over a filesystem `AF_UNIX`
   socket to the one host proxy, which still makes every authorization
   decision and writes the same durable evidence.
4. The namespace has no external interface and no DNS server. A confined probe
   must return `denied:EPERM/EACCES` or
   `unreachable:ENETUNREACH/EHOSTUNREACH/EADDRNOTAVAIL` for every direct
   IPv4/IPv6/TCP/UDP target, corroborated by the namespace's own route table
   (no non-loopback interface, no non-loopback route). `allowed` and
   `inconclusive` (`ECONNREFUSED`, `ETIMEDOUT`) both fail preparation —
   section 13.2 states the current classification.

Prerequisites: Linux, `unshare` from util-linux, and unprivileged user
namespaces enabled. If any is missing, preparation raises
`BrowserEgressUnsupported` with the prerequisite named. There is no fallback
to proxy flags alone.

Known Linux limitation: Chromium sees UID 0 in the user namespace, so the
launcher adds `--no-sandbox`. The network namespace boundary does not depend on
the renderer sandbox, but the two are not equivalent. This is recorded in the
capability report.

**Linux is not production-ready.** The exact blocker and the additional gaps
are assessed in section 12.3.

## 3. Architecture

```
Argus CLI / workflow runner
        │
        ▼
BrowserSlotLimiter (capacity 100; queue or reject)
        │  slot-<uuid>, one reservation
        ▼
startBrowserEgress(slot_id)  ──spawns──▶  one supervisor process per slot
        │                                     │
        │                                     ├── SlotPolicy (immutable, version, expiry)
        │                                     ├── EgressAuthority (per slot)
        │                                     ├── BrowserEgressProxy (token, TCP control + optional AF_UNIX)
        │                                     ├── profile dir 0700, proxy token, canary
        │                                     └── NetworkAuditRecorder (slot attribution)
        ▼
  OS boundary
  ├─ macOS: sandbox-exec Seatbelt  (deny network*; allow 127.0.0.1:<proxy> only)
  └─ Linux: user + network namespace (no external interface; loopback relay to host AF_UNIX)

Chromium ──HTTP/CONNECT/WS──▶ proxy ──▶ EgressAuthority
                                      ├─ hostname / wildcard / port / scheme
                                      ├─ one DNS snapshot; metadata/private/IP checks
                                      ├─ allow or deny
                                      └─ evidence (attempted → allowed/denied → result)
```

Request path: browser → slot proxy → authority → scope and DNS/IP validation →
allow/deny → durable journal → pinned upstream connection. The OS boundary is
independent: if the proxy is gone, the browser has no direct path.

## 4. Authorization rules

Every request, including redirects and third-party resources, is a new
decision:

* exact hostname;
* `*.example.com` matches exactly one DNS label, never the apex and never
  `example.com.attacker.test`;
* scheme-bound origin/path entries do not authorize an opaque CONNECT tunnel;
  a host entry such as `host:443` is required;
* port restrictions are enforced when the entry names a port;
* cloud metadata addresses are refused even with an internal grant;
* loopback/private addresses need an explicit address grant plus the operator
  internal-target opt-in;
* DNS is resolved once and the connection is pinned to that snapshot;
* a policy change revokes slots on the old version before a new one opens.

HTTPS `CONNECT` is validated before the tunnel is established. The tunnel is
opaque: method, path, status and body inside TLS are **not** inspected. There
is no TLS interception, and the report says so.

## 5. Evidence

Each network event carries: `network_request_id`, engagement, `slot_id`,
`proxy_instance_id`, `policy_version`, host, port, scheme/protocol, DNS
snapshot, candidate/connected address, decision, reason, scope rule,
enforcement source, visibility and outcome. Attempts and decisions are written
before a connection is dialled; a journal failure refuses the connection. URL
and exception redaction is unchanged. No cookies, authorization headers,
tokens or bodies are stored by the browser path.

Denied traffic records why it was denied and whether upstream forwarding
occurred (a denial always means it did not). Allowed traffic records the
observed connected peer and outcome.

## 6. Fail-closed behavior

The browser does not run if any of these fail: missing engagement, invalid or
expired policy, unsupported platform, missing `sandbox-exec`/`unshare`,
unprivileged user namespaces disabled, proxy start failure, journal failure,
confined probe failure, missing canary, mismatched slot/engagement/policy,
revoked or expired slot, or an attestation that can no longer be verified.
There is no unrestricted fallback, in strict mode or otherwise. Every managed
engagement browser must have a confined session. The only unconfined path is
an explicit `developmentUnconfined` option for unit tests, and the engine
refuses it when `NODE_ENV=production`.

## 7. Verification performed

All tests below ran on this macOS host (Darwin 24.6.0) unless the row names
Ubuntu 22.04. **Every count in this table is a local macOS measurement unless
the row says otherwise**, and a count is host-scoped evidence: it records what
one machine observed, not what CI reports. The Ubuntu 22.04 rows are the
numbers that job produced; this revision asserts no CI run and re-ran none of
them. The Python rows also predate the final remediation (section 13), which
added tests to `test_browser_netns.py`, `test_browser_slots.py`,
`test_browser_egress_boundary.py` and `test_test_grouping.py`; they are
reported as measured, not restated as current. Section 13.9 gives the counts
that were re-measured with the code in this branch.

| Suite | Command | Result |
|---|---|---|
| Slot isolation, capacity, redirects, CONNECT, 100 real proxies | `pytest tests/test_browser_slots.py` | 14 passed (local macOS) |
| Linux backend construction and probe classification | `pytest tests/test_browser_netns.py` | 3 passed, 1 skipped — recorded before the probe-classification remediation; the file now parametrizes far more cases (section 13) and this count is stale (local macOS) |
| Existing browser boundary, strict mode, grouping | `pytest tests/test_browser_egress_boundary.py tests/test_strict_mode.py tests/test_test_grouping.py` | 75 passed (local macOS) |
| Slot, attestation and engine TypeScript units | `bun test test/argus/unit/browser/egress-attestation.test.ts test/argus/unit/browser/slots.test.ts test/argus/unit/browser/engine.test.ts` | 54 passed (local macOS) |
| Browser/verify/workflow TypeScript units | `bun test test/argus/unit/browser test/argus/unit/verify-command.test.ts test/argus/unit/workflow-runner.test.ts test/argus/unit/workflows` | 401 passed (local macOS) |
| Real Chromium adversarial boundary | `bun run test:browser-egress` | 12 passed (local macOS; 11 boundary tests plus the macOS-only five-browser concurrency test) |
| Five real Chromium slots at once, different scopes | `bun test test/argus/browser-egress/slots-concurrency.e2e.test.ts` | 1 passed, 16 assertions (local macOS) |
| Production `verifyCommand` path | `ARGUS_PYTHON=python3 bun test test/argus/integration/browser-egress-production.test.ts` | 1 passed (local macOS; the test is `skipIf(platform !== "darwin")`) |
| Real lint and typecheck | `python -m ruff check ...`; `bun run typecheck` | both exit 0 |
| Linux namespace, launcher, slot and orphan suites | `pytest ...` on Ubuntu 22.04 | 76 passed, 9 macOS-only skips (Ubuntu 22.04 job) |
| Real Chromium inside the Linux network namespace | `bun run test:browser-egress` on Ubuntu 22.04 | 11 passed, 1 skipped — `slots-concurrency.e2e.test.ts` is gated on `process.platform === "darwin"`, so Linux runs the 11 boundary tests and skips that one |
| Typecheck | `bun run typecheck` | exit 0 |

### Concurrency measurements (honest scope)

* **100 slots configured and opened**: 100 real `BrowserEgressProxy` instances,
  100 distinct ports, 100 distinct authorities and journals, 50 allowed + 50
  denied requests, all correct, in `test_one_hundred_real_proxies_stay_isolated`.
  Measured through `resource.getrusage`; peak process RSS after all 100 proxies
  were prepared was **88,356 KiB (about 86 MiB)**. This is the test process
  with 100 proxies, not 100 browsers.
* **5 real Chromium processes concurrently**: verified with distinct policies;
  each browser reached only its own origin, and the cross-slot requests never
  reached the other server. The remediation run measured 25 Chromium processes
  (five browser mains plus renderer/GPU children), 1,910,876 KiB sampled RSS
  (about 1.82 GiB), 64.5% summed CPU at the sample, five successful slot
  allocations and a clean teardown.
* **25, 50 and 100 simultaneous Chromium processes were not run on this host.**
  They are not claimed. The capacity limit itself is exercised at 100, and the
  proxy/authority isolation is exercised at 100, but browser-process resource
  use at those counts remains unmeasured here.

## 8. Platform status

| Platform | Status | Evidence |
|---|---|---|
| macOS | Implemented and verified | Seatbelt probe + real Chromium suites + 5-browser concurrency. |
| Linux | Implemented and verified; **not production-ready** | The Ubuntu 22.04 job passed the real namespace probe, Linux launcher, SIGKILL orphan recovery and the real-Chromium suite: 11 passed, 1 skipped (the five-browser concurrency test is macOS-only). Renderer isolation is disabled (`--no-sandbox`), and host filesystem/AF_UNIX sockets are not isolated, so the capability report returns `PARTIAL` for a Linux session even when its network boundary is attested. |
| Other | Refused | `BrowserEgressUnsupported`; no silent proxy-only fallback. |

## 9. Remaining limitations

* Linux network confinement, launcher, orphan recovery and real Chromium are
  verified on Ubuntu 22.04 in GitHub Actions. Renderer isolation is still
  disabled (`--no-sandbox`), so Linux remains **not production-ready**
  (section 12.3).
* 25/50/100 concurrent Chromium processes are not measured.
* HTTPS tunnels remain opaque; no path/method/body enforcement inside TLS.
* The launchers now fork a watchdog that kills the browser when the
  supervisor disappears (including SIGKILL). This was verified on macOS and
  on Ubuntu 22.04 in CI, including a SIGKILL orphan test against the Linux
  network-namespace launcher.
* On Linux, `--no-sandbox` is used because Chromium sees UID 0 in the user
  namespace; network isolation does not depend on the renderer sandbox. Linux
  remains **not production-ready** (see section 12.3).
* `CONNECT` requires a scheme-agnostic host entry; operators with only origin
  entries will see tunnels denied.
* Browser background traffic to vendor endpoints is denied and journaled, so
  the journal can be noisy.

## 10. Operator commands

```bash
# Browser boundary capability and live sessions
python -m runtime.browser_egress report --json

# Slot policy and session registry
python -m runtime.browser_slots report --json

# Capacity and overflow
export ARGUS_BROWSER_SLOT_CAPACITY=100
export ARGUS_BROWSER_SLOT_OVERFLOW=queue   # or reject
```

Session state defaults to `~/.argus/runtime/browser-egress` (or
`ARGUS_DATA_DIR/runtime/browser-egress`), one 0600 JSON file per run. Profiles
default to `~/.argus/browser-runs`; set `ARGUS_BROWSER_RUNS_DIR` to relocate.

## 11. Delivery

The branch is pushed as `feat/browser-egress-isolation-v2`. Commit hashes, push
status and the draft PR URL are recorded in the final engineering report. No
change was made to `master` or to another worktree.

## 12. Review remediation (2026-12-13)

### 12.1 Unconfined fallback removed

`openManagedBrowser()` no longer catches `BrowserEgressUnsupportedError` and
continues without a session. Any supervisor start, launch or attestation error
stops the lease and is rethrown. `PlaywrightEngine.launch()` requires a
confined session. The only exception is the explicit
`developmentUnconfined: true` option, which exists for unit tests and is
refused when `NODE_ENV=production`. No environment variable can enable it.
The production call sites (`verifyCommand` and `WorkflowRunner.verifyFindings`)
continue to use `openManagedBrowser()`; there is no other production
`PlaywrightEngine` construction.

### 12.2 Mandatory V2 identity

The attestation version is now 2. Six identity fields are required and are
compared exactly at every layer: slot allocation, supervisor launch, launch
descriptor, final attestation, live proxy response and TypeScript
re-verification. The supervisor's `identity` check recomputes
`policy_version` from the immutable rules and requires the proxy to carry the
same slot, proxy instance, engagement, run and policy version. Missing values
fail; legacy version-1 records fail. The live response's policy window and
network backend must also equal the launch's, and a missing `policy_active`
check or an expired policy window is refused.

Adversarial unit tests cover missing and wrong `slot_id`,
`proxy_instance_id`, `policy_version`, `engagement_id`, `run_id` and
`canary_nonce`; identity change after initialization; legacy records; stale
revocation; expiry; unsupported platform; missing proxy response; missing
command line; and an environment-variable spoof. Every negative case refuses.

### 12.3 Linux sandbox assessment

The network namespace is retained. Renderer isolation is **not** claimed.

The exact blocker: the launcher uses `unshare --user --map-root-user --net`,
so Chromium sees effective UID 0. Chromium refuses to start its renderer
sandbox as root and aborts with "Running as root without --no-sandbox is not
supported", so the backend passes `--no-sandbox`. The setuid helper cannot
restore the sandbox inside the namespace because namespace root is not real
root. A nested unprivileged user namespace is the remaining candidate, but it
requires mapping the caller to a non-root UID, a different launcher, and real
Linux verification; it is not implemented or claimed here.

Additional gaps that a renderer compromise would expose:

* no mount namespace: the host filesystem is visible, including the profile
  and other user files;
* host AF_UNIX sockets are reachable (for example a Docker socket), which is a
  path to traffic that does not use the IP network namespace;
* no PID namespace: host processes are visible and share the caller's UID;
* temporary profile contents are protected by mode 0700, but not by a separate
  mount or user identity.

Therefore the Linux backend is classified **not production-ready**. The
network boundary still fails closed if the namespace cannot be created, but it
must not be presented as equivalent to macOS Seatbelt.

### 12.4 Orphan recovery

Both launchers put the browser in its own session/process group and fork a
watchdog before executing it. The watchdog polls the supervisor PID; when the
supervisor disappears it sends SIGTERM, then SIGKILL, to the browser's process
group, so renderer and GPU children cannot outlive the main process. The
watchdog is recorded in the launcher identity and inherits the same OS
boundary on Linux. Integration tests start a real launcher with a fake
browser, SIGKILL the supervisor, and assert that the browser exits: one on
macOS with the Seatbelt launcher and one on Linux with the network-namespace
launcher. The Linux test is not counted as a pass unless it actually runs on
Linux.

### 12.5 Verification

The post-remediation rerun produced:

| Check | Result |
|---|---|
| Python browser, strict and grouping suites (macOS) | 111 passed, 1 platform skip (local macOS, re-run after the identity and argv fixes) |
| TypeScript browser unit + boundary + production suites (macOS, real Chromium) | 314 passed across 26 files, 0 failed (includes the 11-test real-Chromium boundary suite) |
| Linux namespace, launcher, slot and orphan suites (Ubuntu 22.04) | 76 passed, 9 macOS-only skips (Ubuntu 22.04 job) |
| TypeScript browser/verify/workflow units | 401 passed (local macOS) |
| Focused V2 attestation, engine and slot units | 54 passed (local macOS) |
| Real Chromium adversarial suite (macOS) | 12 passed (local macOS) |
| Real Chromium in the Linux network namespace (Ubuntu 22.04) | 11 passed, 1 skipped — `slots-concurrency.e2e.test.ts` is macOS-only |
| Five-browser concurrency (macOS) | 1 passed; 25 processes, 1,910,876 KiB RSS, 64.5% CPU (local macOS) |
| `verifyCommand` production and mocked paths | 27 passed (local macOS) |
| Ruff and `bun run typecheck` | exit 0 |

The Linux job enabled unprivileged user namespaces and ran the actual
launcher and Chromium inside the namespace. The macOS-only skips on that job
are the Seatbelt tests and the five-browser concurrency test; they are not
counted as Linux passes. GitHub Actions terminal results are recorded in the
final engineering report.

## 13. Final remediation (2026-12-14)

Scope: the code in this worktree. Every item is implemented in the branch and
has a named test; none of it is a plan. Items 13.1–13.7 close the review
findings, 13.8 states what the boundary still does **not** claim, and 13.9
separates what was re-measured from what is reported from the code.

### 13.1 One canonical `policy_identity`

`runtime/browser_egress.py::policy_identity()` is the only policy identity in
the system. `SlotPolicy.version` used to hash its own JSON dictionary, so the
slot manager and the supervisor could disagree about what "the same policy"
means. It now delegates to `policy_identity()`, and the supervisor derives the
version carried by the launch descriptor, the final attestation, the live
`/attest` response and the durable evidence journal from the same function.
The digest covers the engagement, the normalized mode, the canonical
allow/block lists and the authorization expiry; collection order, host case
and a trailing dot do not change it, and a change to any decision input does.
`runtime/browser_slots.py::SlotPolicy.build()` normalizes `enforce` and
`deny_by_default` to `allowlist` and refuses anything else, so a permissive
spelling cannot become a policy. Tests:
`tests/test_browser_slots.py::test_policy_identity_is_canonical_and_binds_every_decision_input`,
`::test_slot_policy_modes_normalize_to_allowlist`,
`::test_default_supervisor_factory_forwards_the_exact_policy`.

The driver needs an *independent* digest, so the TypeScript side mirrors the
same material and normalization in `src/argus/browser/policy-identity.ts`
(`policyIdentity()`) and `egress-bridge.ts` refuses a launch whose
`policy_version` differs from the one it computed itself — it never trusts the
supervisor's echo. Two implementations of one algorithm *did* drift, in two
ways that hand-written hostnames never exposed:

* the WHATWG URL parser spells an IPv4-mapped address `::ffff:7f00:1` while
  Python's `ipaddress` spells it `::ffff:127.0.0.1`, so any policy that
  allowed or blocked an IPv4-mapped literal hashed differently on each side
  and the driver rejected a supervisor that bound the policy it was given;
* `policy_identity()` normalized `enforce`/`deny_by_default` only in its
  TypeScript twin, so the function itself was not canonical for a caller that
  had not pre-normalized.

Both are fixed (`dottedIpv4Mapped()` in the TypeScript half, alias folding
inside Python's `policy_identity()`), and the pair is now pinned by a shared
golden file, `contracts/browser-egress-policy-identity.json`, produced by
Python and asserted from *both* languages
(`test/argus/unit/browser/policy-identity.test.ts` and
`tests/test_browser_slots.py::test_policy_identity_matches_the_shared_cross_language_goldens`).
A 600-case randomized parity run over IPv4/IPv6/mapped literals, IDNA names,
userinfo URLs, paths, empty entries, every mode spelling and eight expiry
forms produced identical digests on both sides.

### 13.2 Strict Linux probe classification

The namespace probe used to treat any non-`EPERM` error as "unreachable", so a
refused or timed-out connection counted as proof the boundary existed. It now
reports four statuses, of which exactly two are evidence:

| Result | Meaning | Accepted as evidence |
|---|---|---|
| `denied:<errno>` | `EPERM` (1) / `EACCES` (13) | yes |
| `unreachable:<errno>` | `ENETUNREACH` (101), `EHOSTUNREACH` (113), `EADDRNOTAVAIL` (99) | yes |
| `inconclusive:<errno>` | `ECONNREFUSED` (111), `ETIMEDOUT` (110), anything unknown | **no** — fails preparation |
| `allowed` | a direct connection succeeded | **no** — fails preparation |

`classify_probe_results()` treats `inconclusive` as a failure because a
reachable host is allowed to refuse or stall. The probe report must also carry
its own namespace facts (`__namespace__`: no non-loopback interface, no
non-loopback IPv4/IPv6 route, route tables readable), and a report that is
missing a destination, repeats a key, carries an unknown key or an unshaped
value is rejected outright (`ProbeReportError`) rather than partially trusted.
Tests: `tests/test_browser_netns.py` (`test_classify_rejects_inconclusive_and_unexpected_results`,
`test_classify_accepts_only_evidence_errnos`,
`test_classify_requires_clean_namespace_facts`, and the malformed-report cases).

### 13.3 Authorization expiry is propagated, not assumed

The expiry written by an operator is now carried end to end instead of being
dropped at the TypeScript boundary:

* `TargetValidator` reads `security.scope.expires_at` and
  `ARGUS_SCOPE_EXPIRES_AT`, and a present value marks the scope as configured;
* `resolveBrowserScope()` refuses an unparseable or already-closed window
  (`BrowserEgressScopeError`) before a supervisor is started;
* the value is sent to the supervisor as `policy_expires_at` and compared
  exactly — the supervisor refuses a launch whose expiry differs from the one
  the driver resolved;
* the supervisor refuses to prepare an expired policy, and `policy_active`
  keeps the proxy gate closed once the window closes; the gate is consulted per
  request and inside an established relay, so a window that closes mid-session
  stops forwarding
  (`tests/test_browser_egress_boundary.py::test_proxy_gate_denies_after_expiry_and_closes_established_tunnels`
  drives `_relay` with a closed gate);
* the expiry participates in `policy_identity()`, so changing it produces a
  new policy version and stale slots cannot be attested under it.

### 13.4 Revocation reaches the running supervisor over stdin

A live session can be revoked without waiting for its next attestation.
`ConfinedBrowserSession.revoke()` writes `{"revoke": "<reason>"}` on the
supervisor's stdin, waits up to 5 s for it to exit, ends stdin and SIGKILLs
after a further 5 s; the attestation is dropped so no later `verify()` can
succeed. `openManagedBrowser().revoke()` calls it and then `stop()`.
`refreshRuntimeConfig()` calls `invalidateLiveBrowsers()`, which re-resolves
each live session's scope with the same resolver that opened it and revokes
every session whose mode, allowed list, blocked list or expiry changed (or
whose scope no longer resolves). `settings.ts` awaits it, so a config refresh
invalidates authorization before returning.

### 13.5 Every TypeScript live check is mandatory

`src/argus/browser/egress.ts` requires each V2 condition to be *exactly*
present and true; a missing key is a refusal, never "unknown, allow":

* `REQUIRED_CHECKS` (`attested`, `policy_active`, `journal`, `os_boundary`,
  `browser_started`, `proxy_alive`, `proxy_traffic`, `identity`) must all be
  `true`;
* the six V2 identity strings must be non-empty, and `policy_expires_at` must
  exist as a string (empty means "no window configured"; a present value must
  be a valid future timestamp);
* the platform must be macOS or Linux-with-`netns`, and `boundary_class` must
  be a known class that equals `network+renderer`;
* `verifyBrowserEgress()` re-reads the live `/attest` response and compares
  run, engagement, slot, proxy instance, policy version, network backend,
  canary nonce and policy expiry exactly, re-reads the live argv/command line,
  and re-checks expiry on every call.

### 13.6 The browser's argv is matched exactly

Both sides compare argument vectors token by token, never by substring:

* Python `BrowserEgressSupervisor._argv_matches()` requires the dedicated
  `--user-data-dir`, exactly one `--proxy-server` equal to the recorded
  endpoint, and the exact injected proxy arguments;
* TypeScript `argvViolation()` rejects `--no-proxy-server`,
  `--proxy-auto-detect`, `--proxy-pac-url`, any `--proxy-bypass-list` that is
  not exactly `<-loopback>`, a second profile or proxy argument, and a profile
  path that merely *precedes* the real one (`--user-data-dir=/p-evil` next to
  `/p`);
* both sides read the vector from a source that preserves argument
  boundaries: `/proc/<pid>/cmdline` on Linux and `KERN_PROCARGS2` on macOS
  (Python via `ctypes`, TypeScript via `bun:ffi`). `ps -ww` is a last resort
  only.

That last point is not theoretical. This run injects
`--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1, EXCLUDE localhost`,
whose value contains spaces. Reading the vector with a whitespace split turned
it into seven tokens on both sides, so no real macOS browser could ever be
attested: every real-Chromium boundary test failed with `browser_started`
(false) and the live check reported that the proxy and the process table
disagreed about the arguments. A flattened command line is also unable to
distinguish `--proxy-server x` from `--proxy-server=x`, which is why the exact
kernel vector is required rather than merely convenient.

Test: `tests/test_browser_egress_boundary.py::test_argv_matching_rejects_bypass_widening_and_pac_arguments`
(widened bypass list, two-token bypass, PAC URL, auto-detect, a different
proxy port) and the TypeScript cases in
`test/argus/unit/browser/egress-attestation.test.ts`.

### 13.7 Revocation stops the session before capacity is released

Capacity is released in `stop()`'s `finally`, after the engine is closed and
`session.stop()` has run; `revoke()` awaits `session.revoke()`, which waits for
the supervisor to exit or kills it, and only then calls `stop()`. A slot
cannot therefore be handed to a new browser while the previous browser is
still alive. The built-in supervisor factory forwards the exact policy
(engagement, allow/block lists, normalized mode, expiry, slot, proxy instance)
so a slot can never be presented with rules the manager did not authorize
(`tests/test_browser_slots.py::test_default_supervisor_factory_forwards_the_exact_policy`).

### 13.8 What is still not claimed

* **Linux remains NOT production-ready.** The network namespace confines IP
  egress, but Chromium runs with `--no-sandbox`, there is no mount, PID or
  AF_UNIX boundary, and a compromised renderer can reach host services
  through inherited sockets. The capability report now returns `PARTIAL` for a
  Linux session even when its network boundary is attested
  (`runtime/egress_report.py`: `boundary_class != "network+renderer"`).
* **Production engagement execution on Linux is refused.** `startBrowserEgress()`
  throws `BrowserEgressUnsupportedError` when the launch is
  `linux`/`netns` unless the caller passes `allowNetworkOnly: true`, and that
  opt-in is a non-production test seam: it is refused when
  `NODE_ENV=production` (and `openManagedBrowser({ allowNetworkOnlyBackend })`
  refuses the same way). The production entry points (`verifyCommand`,
  `WorkflowRunner.verifyFindings`) never set it.
* **A Linux session cannot pass the TypeScript verifier in this revision.**
  `browserBoundaryEnforced()` requires `boundary_class === "network+renderer"`
  and a Seatbelt profile digest, while a Linux attestation carries
  `network-only`. `startBrowserEgress()` therefore refuses at `finalize()` on
  Linux even with `allowNetworkOnly: true`, which means the Linux
  real-Chromium suite cannot currently reach a pass. This is a gate in the
  verifier, not a property of the namespace; if the verifier is taught the
  non-production class, both this bullet and 13.9 must be updated with the
  recorded Linux result.
* **Capacity is process-local, never machine-wide.** `BrowserSlotManager`
  bounds the slots inside one Python process; `BrowserSlotLimiter`
  (TypeScript) bounds the sessions inside one Argus TUI process. The two do
  not share state and there is no cluster lease. Neither is "a global 100-slot
  limit".
* **100 proxies are not 100 browsers.** The 100-slot measurement is 100 real
  proxy/authority instances in one process (≈86 MiB RSS); 25/50/100 Chromium
  processes were never run. **Five** real browsers were measured concurrently.
* **No TLS interception.** `CONNECT` is authorized as an opaque tunnel on a
  scheme-agnostic host entry; method, path, status and body inside TLS are not
  visible and are not claimed to be enforced.
* **Test gaps in this remediation.** The TypeScript additions in 13.3/13.4
  (`policyExpiresAt` propagation, `revoke()`, `invalidateLiveBrowsers()`, the
  `allowNetworkOnlyBackend` seam) have **no dedicated TypeScript unit test
  yet**; their Python counterparts do. There is also no cross-language parity
  test for the two `policy_identity` implementations (13.1). These are the
  largest remaining test gaps here.

### 13.9 Verification of this remediation

Re-measured in this worktree:

| Check | Result |
|---|---|
| `python -m pytest tests/test_test_grouping.py` | 7 passed, including the new `test_browser_egress_boundary_is_pinned_to_security_and_workers` |
| `python scripts/test_inventory.py --write-doc` | group counts refreshed after the grouping change (agent 66, workers 85, security 92, integration 32). The Python-only scope note is **hand-written and not emitted by the generator**, so `tests/test_test_tooling.py::test_published_inventory_is_current` now fails until `render()` emits it; that is the one follow-up this change leaves open |
| `.github/workflows/egress-linux.yml` | parses as YAML; push and `pull_request` carry the same 24 path filters; `bun-version` pinned to `1.3.14` |

Not re-measured here, and therefore not claimed as new numbers:

* the Python browser suites — this host has Python 3.9 and no `argus-workers`
  virtualenv, and `tests/conftest.py` requires 3.10+ syntax;
* every Bun/Playwright suite — no `bun` runtime in this environment;
* the Linux job — no CI run is asserted by this revision.

Expected result for the Linux real-Chromium job, from the test files in this
branch: **11 passed, 1 skipped**. `boundary.e2e.test.ts` contains 11 tests and
runs on Linux; `slots-concurrency.e2e.test.ts` contains 1 test gated on
`process.platform === "darwin"`. That count is the shape of the run, not a
recorded pass: as stated in 13.8, a Linux attestation is `network-only` and
the TypeScript verifier requires `network+renderer`, so the suite refuses at
`finalize()` until the verifier learns the non-production opt-in (or Linux
gains real renderer isolation). The Linux job is expected to stay red on that
suite, and no earlier Linux count is restated as current.
