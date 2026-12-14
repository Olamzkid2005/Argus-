# Browser egress boundary: strict enforcement for Argus-managed Chromium

> **V2 supersession notice (read this first).** This document records the V1
> boundary (`feat/browser-egress-boundary`). Where it disagrees with the code
> on `feat/browser-egress-isolation-v2`, the V2 report
> (`docs/reports/browser-egress-isolation-v2.md`) and the code win. The
> following V1 claims are **superseded**, and each is marked in place below:
>
> * Linux is **not** `UNSUPPORTED` any more: V2 has a user/network-namespace
>   backend. It confines IP egress but not the renderer (Chromium runs
>   `--no-sandbox`; no mount, PID or AF_UNIX isolation), so the capability
>   report returns `PARTIAL`, Linux is **not production-ready**, and
>   production engagement execution on Linux is refused unless the explicit
>   non-production `allowNetworkOnly` test seam is used.
> * `ENFORCED` is **not** macOS-only. macOS Seatbelt is still the only backend
>   that can claim `network+renderer`, which is why Linux stays `PARTIAL`; the
>   boundary classes, not the platform name, decide.
> * There is **no** "non-strict run keeps the request guard only" fallback any
>   more. Every managed launch needs an attested session; only the explicit
>   `developmentUnconfined` unit-test option can skip confinement, and it is
>   refused under `NODE_ENV=production`.
> * A SIGKILLed supervisor no longer orphans the browser indefinitely: both
>   launchers fork a watchdog that kills the browser's process group.
> * The confined probe is no longer "EPERM only" as a universal rule: that is
>   the macOS Seatbelt expectation. The Linux probe reports
>   `denied`/`unreachable:<errno>` evidence and treats `inconclusive`
>   (ECONNREFUSED/ETIMEDOUT) as a failure.
> * The test counts in §7 and §12.6 are V1 local macOS records and are stale.

Branch: `feat/browser-egress-boundary`
Base: `origin/master` = `5101d344410a4155a0ea660b83a517702dc0f761`
Worktree: `.worktrees/browser-egress-boundary`

`feat/browse-integration-spike` and every other worktree were left untouched (verified:
`feat/browse-integration-spike` remained at `1786cfed` before and after this work).

## 1. What existed, and what was reused

| Component | Reused as |
|---|---|
| `runtime/egress_authority.py` | The single authorization decision (`EgressAuthority.evaluate`): hostname scope + Phase 6 engagement policy, one DNS snapshot, per-address metadata/private/loopback validation, address pinning. |
| `runtime/egress_audit.py` | `NetworkAuditRecorder` lifecycle (`attempted` → `allowed`/`denied` → `completed`/`failed`), fail-closed `AuditUnavailable`, URL/exception redaction. |
| `agent/continuity_repository.py` | The durable continuity journal, unchanged. |
| `runtime/egress_report.py` | The fixed status vocabulary and `strict_refusal` gate. |
| `runtime/browser_egress_state.py` | Per-session lifecycle registry: prepared / attested / ended / failed, with supervisor, browser and proxy liveness checked on read. |
| `runtime/strict_mode.py` | The one strict-egress decision (environment, then the `STRICT_EGRESS` flag), fail-closed when unreadable. |
| `argus/browser/engagement-egress.ts` | Production scope resolution and the managed confined session used by the `verify` command and the workflow runner. |
| `argus/shared/target-validator.ts` `authorizeTarget()` | The operator's authorization decision, extracted from `validateTarget()` so the browser resolver and target validation cannot disagree. |
| `aee/target_egress.py` | Not adapted directly: its mechanism is pre-connected `AF_UNIX` socketpairs plus a Seccomp/Seatbelt deny-all, which Chromium cannot use. Its *Seatbelt profile style* and confined-probe technique were reused, and its `confinement_kind()` remains the platform capability source. |
| `argus/browser/scope-guard.ts` | Unchanged. Still the request-level (Playwright) guard; now explicitly not presented as a network boundary. |
| Browser verifiers (`bola`, `priv-esc`, `xss`, …) | Unchanged. No isolated-session or pre-navigation instrumentation was removed. |

No second authorization engine was added. The browser proxy calls `EgressAuthority` for every
destination, exactly like the AEE broker and first-party HTTP paths.

## 2. The weakness this replaces

`browserBoundaryEnforced()` returned true when `ARGUS_BROWSER_EGRESS_ENFORCED=1` was set. That is
now impossible: the function takes an attestation object (no environment parameter exists in its
signature), and the only producer of a valid attestation is the runtime supervisor after its
checks pass. `ARGUS_STRICT_EGRESS` still only *requests* strict mode.

## 3. Chosen design and why

```
Playwright (Bun)  ──spawns──▶  Argus launcher (per run, generated)
                                   │  rewrites --user-data-dir → dedicated profile
                                   │  strips proxy overrides, records PID+argv
                                   ▼
                              sandbox-exec -f chromium.sb
                                   │  (allow default)(deny network*)
                                   │  allow outbound only to 127.0.0.1:<proxy port>
                                   ▼
                                Chromium (+ renderer/GPU/network children inherit the profile)
                                   │  all HTTP(S)/WS traffic forced through
                                   ▼
                         Argus egress proxy (loopback, per-run token)
                                   │  EgressAuthority.evaluate per destination
                                   │  NetworkAuditRecorder lifecycle per attempt
                                   ▼
                              authorized destination(s), pinned addresses only
```

Three properties make this enforcement rather than interception:

> **V2 note.** This section describes the macOS (Seatbelt) backend, which is
> unchanged. On Linux the OS boundary is a user + network namespace instead:
> the browser has only its own loopback, and its proxy traffic reaches the host
> proxy through a filesystem `AF_UNIX` relay. The forced-proxy and attestation
> properties below are identical on both backends.

1. **OS boundary.** The Seatbelt profile denies every network operation except the loopback
   proxy port; Unix-socket IPC and loopback *listening* are allowed because they are not egress.
   The profile is inherited by every Chromium child process. This is proven, not assumed: at
   preparation time a child is launched under the same profile file and must fail (EPERM) to
   connect to loopback, private, metadata, public and IPv6 addresses, and to send UDP to DNS,
   QUIC (443/udp) and STUN (3478/udp). An "unreachable" result is explicitly not counted as a
   pass.
2. **Forced proxy.** Chromium is launched with `--proxy-server=<loopback proxy>`,
   `--proxy-bypass-list=<-loopback>`, `--disable-quic`, WebRTC `disable_non_proxied_udp`,
   `--disable-features=DnsOverHttps,AsyncDns,UseDnsHttpsSvcb` (merged with Playwright's list) and
   `--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1, EXCLUDE localhost`. The exclusions
   are only the proxy endpoint itself; every destination name still goes to the proxy.
3. **Dedicated profile and process identity.** The launcher removes Playwright's profile
   argument, forces the per-run `0700` profile, records `{pid, argv}` before `exec`, and the
   profile survives into Chromium because `exec` preserves the PID. `finalize()` reads that
   identity, reads the live command line from `ps`, and requires both to name the dedicated
   profile and the forced proxy.

### Why not `connectOverCDP`

The supervisor was first built to own the browser and let Playwright attach over CDP. That
transport was rejected after measurement, not assumption:

* raw TCP to `/json/version` worked; a raw WebSocket CDP handshake and `Browser.getVersion`
  worked under the Seatbelt profile;
* Playwright 1.59.1 `connectOverCDP` timed out **unconfined**, against a Chromium Playwright
  itself had just launched (control run), and succeeded only when the same client ran under
  Node instead of Bun 1.3.14.

So the CDP failure was a Playwright-under-Bun limitation, unrelated to the boundary. Keeping
Playwright's own pipe transport (and confining the browser with the launcher) preserves every
Playwright capability: contexts, `route`, `routeWebSocket`, `addInitScript`, HAR, video.

## 4. Attestation: the only path to `ENFORCED`

`prepare()` returns a **launch descriptor**, not an attestation, and records the capability as
`PARTIAL`. After the driver launches the browser through the wrapper and proves the proxy path
with a canary (`http://argus-egress-canary.invalid/__argus_canary__` → run nonce), `finalize()`
requires, and records, all of:

| # | Condition | Evidence |
|---|---|---|
| 1 | Expected Argus-managed process | launcher `{pid, argv}` **and** live `ps` command line agree |
| 2 | Dedicated profile | both name `--user-data-dir=<per-run profile>`; mode `0700`; run marker file |
| 3 | OS boundary active | confined probe: 9 direct egress attempts all `EPERM` (macOS Seatbelt expectation; the Linux probe instead requires `denied:EPERM/EACCES` or `unreachable:ENETUNREACH/EHOSTUNREACH/EADDRNOTAVAIL` for every destination and fails on `inconclusive`) |
| 4 | Traffic forced through boundary | canary nonce delivered only by the proxy; `proxy_traffic` requires `canary_hits ≥ 1` and `requests_seen ≥ 1` |
| 5 | Bound to engagement and scope | `engagement_id` and a SHA-256 of the normalized rules are in the attestation; the driver refuses a mismatch |
| 6 | Authorization via existing policy | every proxied destination goes through `EgressAuthority` |
| 7 | Durable journal operational | journal probe at prepare **and again** at finalize; failure = refusal |
| 8 | Bypass attempts blocked | the confined probe battery above |
| 9 | Boundary still live at attestation | `proxy_alive` (accept loop running) plus the canary |

The TS driver re-verifies before use (`verifyBrowserEgress`): live `/attest` response must match
run id, engagement, nonce and checks; the command line must still match; the record must not be
expired. `strict egress` refuses `launch()` without a confined session and refuses `navigate()`
when the verified attestation is absent or expired.

## 5. Platform behaviour

**SUPERSEDED for Linux (V2).** The table below is the V1 record. Linux is not
`UNSUPPORTED` in the current code; macOS remains the only backend that can
claim a renderer-isolating boundary.

| Platform | Status | Reason |
|---|---|---|
| macOS | `ENFORCED` (when attested) | `sandbox-exec` applies a network-only Seatbelt profile inherited by all Chromium children. **Still accurate.** |
| Linux | ~~`UNSUPPORTED`~~ → **superseded** | ~~The existing Seccomp filter denies `socket(2)` outright. A browser that cannot create a socket cannot reach an Argus proxy; BPF cannot filter `connect()` addresses.~~ V2 adds a user + network namespace backend: the browser has no external interface and reaches the host proxy through a filesystem `AF_UNIX` relay, so IP egress is confined. The renderer is **not** isolated (`--no-sandbox`, no mount/PID/AF_UNIX boundary), so the capability report is `PARTIAL`, Linux is **not production-ready**, and production engagement execution on Linux is refused unless the non-production `allowNetworkOnly` test seam is used. See the V2 report §2.3, §12.3, §13.8. |
| Others | `UNSUPPORTED` | No confinement mechanism. **Still accurate.** |

Capability states are unchanged in vocabulary; the browser entry is derived from the
runtime registry (`runtime/browser_egress_state.py`) rather than hard-coded, and cannot
be `ENFORCED` unless a completed attestation set it. V2 adds the `boundary_class`
field to that decision: only `network+renderer` (macOS Seatbelt) may back
`ENFORCED`, so a Linux session is reported `PARTIAL` even when its network
boundary is genuinely attested.

## 6. Browse integration

`feat/browse-integration-spike` is not on `master`, so no Browse code exists on this branch. The
policy this branch establishes for it:

* A strict engagement must not attach to a user Chrome profile. An attached personal browser has
  no Argus process identity, no dedicated profile and no forced path, so it can never satisfy
  the attestation and must not be labelled `ENFORCED`.
* Browse may continue for non-strict work. In strict mode it must consume a
  `ConfinedBrowserSession` from `startBrowserEgress()` and launch through it, or refuse.
* `PlaywrightEngine` accepts `confined`; with `ARGUS_STRICT_EGRESS=1` and no confined session it
  throws `BrowserEgressAttestationError` instead of opening a browser.

## 7. Adversarial test results

> **Stale counts — superseded.** Everything numeric in this section is a V1
> local macOS record. `test_browser_egress_boundary.py` has grown since (the
> V2 remediation added permissive-mode refusal, the proxy expiry gate, exact
> argv matching and slot tests), and the current numbers are in the V2 report
> §7 and §13.9. The behaviour described below still holds and is still tested;
> only the counts are historical.

Run with local controlled servers only (no external targets).

Python (`argus-workers/tests/test_browser_egress_boundary.py`, 23 test functions at the V1
revision — the file has since grown): profile shape; real
Seatbelt probe of 5-9 direct destinations; in-scope allow with journal lifecycle; out-of-scope
denial with sentinel hit count unchanged; token required; direct IP/private/loopback/metadata/IPv6
denials; DoH/alternative resolver destinations denied; DNS-rebinding answer (authorized name →
loopback) denied before dialling; canary returns only the nonce; control endpoints unreachable as
proxied targets; **journal failure refuses an in-scope connection**; env var cannot attest;
unsupported platform fails closed (UNSUPPORTED); missing engagement fails closed; offline journal
fails attestation; prepared launch is not `ENFORCED`; finalize without a browser is refused;
closed proxy leaves no egress path.

JS/real Chromium (`Argus-Tui/packages/opencode/test/argus/browser-egress/boundary.e2e.test.ts`,
11 tests, `bun run test:browser-egress`; the directory also holds the macOS-only
`slots-concurrency.e2e.test.ts`, so the same command is 12 tests on macOS and 11 + 1
skip on Linux when the Linux backend is accepted — see V2 §13.9 for the current
Linux blocker): attestation is real and the process argv matches;
in-scope navigation loads through the proxy; out-of-scope top-level navigation gets the proxy's
403 and the sentinel receives **0** connections with a durable denial; fetch/XHR/img/script/
stylesheet/iframe likewise (0 hits + journal denial); direct IP, `[::1]`, private, AWS/Alibaba
metadata and DoH refused (0 hits + journal denial); WebSocket **attempted by the browser**, never
reaches the server (0 upgrade attempts), and the denial is in the journal; form submission
blocked; redirect hop blocked; service worker (registered + controller established, real fetch
event) blocked; a SIGKILLed browser invalidates the attestation; the engine launches strict,
navigates in scope, and refuses once stopped.

Observed results (this machine, macOS — **historical V1 numbers, not current**):

| Suite | Result |
|---|---|
| `pytest tests/test_browser_egress_boundary.py` (proxy, CONNECT, methods, lifecycle) | 48 passed |
| `pytest tests/test_strict_mode.py` | 21 passed |
| `pytest` egress authority/audit, policy, adversarial, target egress, verification HTTP, scope/engagement/aee (14 files) | 347 passed |
| `pytest` tool runner, verification agent, test grouping (4 files) | 67 passed |
| `bun test test/argus/browser-egress` (real Chromium) | 11 passed |
| `bun test` browser unit + strict mode + engagement scope + verify/workflow/CLI + production integration (25 files) | 334 passed |
| `bun test test/mcp` | 45 passed |
| `bun run typecheck` (packages/opencode) | exit 0 |
| `ruff check` on changed Python | clean |
| `oxlint` on changed TS | 0 errors |

One `PytestUnhandledThreadExceptionWarning` (`ConnectionAbortedError`) appears only when the
untouched `test_egress_authority_audit.py` / `test_target_egress*.py` / `test_egress_policy.py`
run together; it is not produced by the browser suite and is pre-existing.

## 8. Bypasses proven blocked (with the actual network outcome)

| Attempt | Result |
|---|---|
| Out-of-scope navigation / redirect / form | Proxy 403; sentinel received nothing; journal denial |
| fetch, XHR, img, script, stylesheet, iframe | Proxy 403; 0 sentinel hits; journal denial |
| WebSocket | Browser attempted; 0 upgrade requests reached the server; journal denial |
| Direct IP, `127.0.0.1`, `10/8`, `169.254.169.254`, `100.100.100.200`, `[::1]` | Proxy 403 where routed; direct sockets EPERM under Seatbelt; journal denial |
| DNS rebinding (authorized name → loopback) | Denied from the single validated snapshot |
| DNS-over-HTTPS / alternative resolvers | Proxy 403; direct DNS EPERM |
| UDP DNS, QUIC, STUN | EPERM in the confined probe (macOS Seatbelt; the Linux probe reports `denied`/`unreachable` and fails on `inconclusive`) |
| Service worker fetch | Blocked; journal denial |
| Proxy/broker unavailable | No direct path; confined probe still denies direct egress (EPERM on macOS); strict refuses |
| Audit journal unavailable | In-scope connection refused; attestation FAILED |
| Browser crash | Attestation no longer verifies |
| Env spoof (`ARGUS_BROWSER_EGRESS_ENFORCED=1`) | Report stays `PARTIAL`; engine refuses |
| Unconfined/attached browser | Strict mode refuses; no fallback exists |

## 9. Remaining limitations

* ~~**macOS only.**~~ **SUPERSEDED (V2).** ~~Linux strict browser egress is `UNSUPPORTED` (Seccomp
  socket deny cannot coexist with a proxy-routed browser).~~ Linux now has a user/network-namespace
  backend; it confines IP egress but not the renderer (`--no-sandbox`, no mount/PID/AF_UNIX
  isolation), so it is reported `PARTIAL` and is **not production-ready**. Production engagement
  execution on Linux is refused unless the non-production `allowNetworkOnly` test seam is used.
* **HTTPS tunnels are opaque.** Method, path and status inside `CONNECT` are not visible; only
  destination authorization and connection-level facts are journaled. **Still accurate** (the V2
  report says the same: `CONNECT` stays opaque and no TLS interception is claimed).
* **Per-process guarantee.** Enforcement covers the browser launched through the wrapper. An
  attached user Chrome is not covered and is refused in strict mode. **Still accurate.**
* ~~**SIGKILL of the supervisor** can orphan the browser.~~ **SUPERSEDED (V2).** ~~stdin
  close/SIGTERM/SIGINT/SIGHUP clean up ... only an uncatchable kill leaves an orphan, which the
  Seatbelt profile still confines until it exits.~~ Both launchers now put the browser in its own
  process group and fork a watchdog before `exec`; when the supervisor disappears by any means,
  including SIGKILL, the watchdog sends SIGTERM then SIGKILL to that group, so renderer and GPU
  children cannot outlive it. Verified on macOS and on the Linux network-namespace launcher
  (V2 report §12.4).
* **Chrome background traffic** (e.g. `clients2.google.com`) is denied and journaled as denials;
  it is not suppressed, so the journal is noisy rather than silent. **Still accurate.**
* ~~**No network-namespace isolation.**~~ **SUPERSEDED (V2).** ~~The boundary is Seatbelt +
  forced proxy, not a separate network namespace; that is sufficient to deny the browser egress,
  and was chosen because it needs no elevated privileges.~~ The Linux backend is now a user +
  network namespace with a filesystem `AF_UNIX` relay to the host proxy. macOS still uses Seatbelt;
  that is a platform difference, not a macOS-only product.
* **CONNECT needs a scheme-agnostic grant.** An `https://host:port` origin entry does not
  authorize a CONNECT tunnel (its payload cannot be classified); the production resolver adds a
  port-scoped host entry for the engagement target precisely for this. Operators who configure
  only origin entries will see browser tunnels denied and must add a host entry. **Still
  accurate** (V2 authorizes CONNECT as `tcp` with `tunnel = True` against host entries).
* **Strict mode is fail-closed.** An unrecognized `ARGUS_STRICT_EGRESS` value or an unreadable
  feature-flag store resolves to strict, not permissive. **Still accurate** (V2 makes
  `runtime/strict_mode.py` the single resolver for Python and TypeScript).
* ~~**Non-strict fallback is explicit.**~~ **SUPERSEDED (V2).** ~~On a platform without a Chromium
  boundary, a non-strict run keeps the request guard only; that state is never called confined and
  the report stays `PARTIAL`/`UNSUPPORTED`.~~ The fallback no longer exists: every managed launch
  needs an attested session, a supervisor start/launch/attestation error stops the lease and is
  rethrown, and the only way to skip confinement is the explicit `developmentUnconfined`
  unit-test option, which is refused when `NODE_ENV=production` (V2 report §12.1).

## 10. Conditions required before reporting `ENFORCED`

> **V2 qualification.** Item 1 is no longer the only platform path, and item 3
> is the macOS expectation. The current rule is stated in
> `src/argus/browser/egress.ts::browserBoundaryEnforced()`: the platform must
> be macOS, or Linux with `network_backend === "netns"`, and the
> `boundary_class` must equal `network+renderer`. Only macOS Seatbelt produces
> that class today, so a Linux session's IP egress may be genuinely confined and
> still fail this check: it is reported `PARTIAL`, never `ENFORCED`, and the
> driver refuses to finalise it (V2 report §13.8).

All of the following must hold simultaneously, for the current process and run:

1. macOS with a working `sandbox-exec` (or, in V2, Linux with the
   network-namespace backend — which cannot reach `ENFORCED`; see the
   qualification above);
2. an engagement id and a normalized scope (fingerprint recorded);
3. on macOS, the confined probe returns `EPERM` for every direct egress attempt
   (IPv4/IPv6/UDP/QUIC/STUN); on Linux, every destination must be
   `denied:EPERM/EACCES` or `unreachable:ENETUNREACH/EHOSTUNREACH/EADDRNOTAVAIL`,
   with the namespace's own route table showing no non-loopback route, and
   `inconclusive` fails preparation;
4. the journal accepts an `attempted` + `denied` record at prepare **and** at finalize;
5. a browser launched by this run's wrapper is alive, and its recorded PID/argv and live `ps`
   line both name the dedicated profile and the forced proxy;
6. the attestation proxy has carried the browser's canary request and at least one proxied
   request;
7. the TS driver's live re-verification (run id, engagement, nonce, checks, command line, expiry)
   passes — in V2 every check is mandatory and a missing key is a refusal.

If any condition fails, the supervisor reports `FAILED` and strict mode refuses browser
execution. There is no path from an environment variable to `ENFORCED`.

## 11. Production readiness

The production entry points are now wired: `verifyCommand` and the workflow runner's finding
verification both resolve the engagement's authoritative scope and run through
`openManagedBrowser`, which stops the session in a `finally` on every exit path. The
production integration test drives `verifyCommand` end to end with a real engagement store,
a real server and a real confined browser, and checks that the verifier's engine is attested,
that a relaunch after the verifier's own `close()` stays attested, that another origin is
unreachable, and that the capability report is no longer `ENFORCED` afterwards.

~~Remaining before production: add a Linux network-namespace or equivalent story if Linux strict
browser work is required~~, and decide how long per-run browser directories are retained (they
contain only the launcher, profile marker and Seatbelt profile; no credentials are written).

> **V2 correction.** The Linux network-namespace story now exists (V2 report §2.3), so that
> half of the sentence is done. It does **not** make Linux production-ready: the renderer is
> not isolated, the capability report is `PARTIAL`, and production engagement execution on
> Linux is refused unless the non-production `allowNetworkOnly` test seam is used. The
> directory-retention question is still open.

## 12. Production hardening (this revision)

### 12.1 Actual production integration

Two production call sites built a bare `PlaywrightEngine`: `commands/verify.ts` and
`WorkflowRunner.verifyFindings`. Both now call `openManagedBrowser` from
`argus/browser/engagement-egress.ts`:

* the engagement id comes from the engagement that owns the finding (the store lookup the
  command already performs), never from a model:
* the target comes from the engagement record (`EngagementStore.getEngagement`);
* the allowlist and blocklist come from `TargetValidator` (which also applies
  `ARGUS_SCOPE_MODE` / `ARGUS_ALLOWED_TARGETS`); a configured allowlist must authorize the
  engagement target before a session opens, and a configured-but-empty allowlist or a
  `fail_closed` configuration refuses the browser;
* the engagement target also contributes a port-scoped host entry (`host:port`), because HTTPS
  to it arrives as an opaque CONNECT tunnel and a scheme-bound entry cannot authorize a tunnel;
* the identical entry list and `mode: "allowlist"` are handed to the egress supervisor and to
  the engine's request guard, so the two layers cannot disagree;
* `stop()` closes the engine and stops the supervisor, is idempotent, and runs in a `finally`
  for success, a thrown verifier, a timeout and a cancellation. The engine treats the session
  as externally owned, so the verifier's own `close()`/relaunch cycle keeps the same attested
  session instead of silently launching unconfined;
* ~~a run on a platform that reports no boundary continues under the request guard only when
  strict mode is off; a boundary that was attempted and failed to attest is never downgraded.~~
  **SUPERSEDED (V2):** the request-guard-only fallback is gone. `openManagedBrowser()` no longer
  catches `BrowserEgressUnsupportedError`, every supervisor start/launch/attestation error stops
  the lease and is rethrown, and `PlaywrightEngine.launch()` requires a confined session. The only
  exception is the explicit `developmentUnconfined` unit-test option, refused when
  `NODE_ENV=production` (V2 report §12.1).

The production integration test (`test/argus/integration/browser-egress-production.test.ts`)
runs `verifyCommand` with a real store and server and asserts the above, including that the
report is no longer `ENFORCED` after the command returns.

### 12.2 Enforcement-state lifecycle

The registry used to be one process-global value in the supervisor process, invisible to the
reporting process and overwritten by whichever run wrote last. It is now one JSON record per
run under `ARGUS_BROWSER_EGRESS_STATE_DIR` (default `~/.argus/runtime/browser-egress`), written
atomically with mode 0600. Every read evaluates liveness: a session is only `ENFORCED` while
its recorded supervisor PID is alive, its browser PID is alive and its proxy port still accepts
a connection. Otherwise it is demoted to `FAILED` (`phase: lost`) with the reason that failed
and the demotion is persisted.

A clean `close()` writes `phase: ended`; a failure is never converted into a clean end. The
aggregate reports `ENFORCED` when any attested session is live (with `active_sessions`,
per-session summaries and every engagement), `PARTIAL` for a prepared-but-unattested boundary
or an ended one, `UNSUPPORTED` before `FAILED` on platforms with no mechanism, and `FAILED`
for a lost or failed live session. Concurrent engagements keep separate records and never
overwrite each other. Regressions cover normal shutdown, browser crash, supervisor loss, proxy
loss, two simultaneous sessions and a new run after a successful one.

### 12.3 CONNECT scheme authorization

`_scheme_for_port()` guessed `https` for 443/8443/9443 and `http` otherwise. That let an
HTTP-only grant authorize a CONNECT tunnel on a custom port even though the tunnel can carry
TLS, WebSocket or any other protocol, and it denied legitimate WSS on nonstandard ports.

CONNECT is now authorized as `tcp` with `EgressRequest.tunnel = True`. The authority filters the
scope to entries that do not claim a scheme: host entries (optionally port-scoped) and explicit
operator globs. Origin and path entries stay scheme-bound and cannot authorize a tunnel; the
denial says so and names the required host entry. Tunnels are journaled with `scheme: "tcp"`.
Hostname, address, DNS-pinning and Phase 6 checks are unchanged.

### 12.4 HTTP method policy

`ALLOWED_METHODS` is now enforced in `_handle_http` after the target is parsed and before the
canary path, authorization or dialling. An unlisted method is journaled as a denial and
answered with 405, so the target receives nothing. Tests cover the seven allowed methods and
TRACE, TRACK, an extension method (`PROPFIND`) and an arbitrary method (`FROBNICATE`).

### 12.5 Strict-mode configuration

Python resolved strict mode from `ARGUS_STRICT_EGRESS` and then called a non-existent
`feature_flags.is_feature_enabled`, so the `STRICT_EGRESS` flag silently never applied. The
browser engine read only the environment variable.

`runtime/strict_mode.py` is now the single resolver: a recognized `ARGUS_STRICT_EGRESS` value
wins; otherwise the flag store (`is_enabled("STRICT_EGRESS")`, including `ARGUS_FF_STRICT_EGRESS`
and the DB) is consulted. An unrecognized value, or a flag store that raises, resolves to
`enabled: True` with a reason. The TypeScript engine asks `python -m runtime.strict_mode --json`
for the same answer, caches only that subprocess answer, keeps the environment live, and also
fails closed when the helper cannot answer. `egress_authority.strict_egress_enabled()` delegates
to the same resolver, so the workers and the browser cannot disagree.

### 12.6 New test results

> **Stale — superseded.** These are V1 local macOS counts. `test_browser_egress_boundary.py`,
> `test_browser_slots.py`, `test_browser_netns.py` and `test_test_grouping.py` have all changed
> since, and `bun run test:browser-egress` now reports 12 tests on macOS (11 boundary + 1
> macOS-only concurrency) and 11 + 1 skip on Linux. Current numbers: V2 report §7 and §13.9.

| Suite | Result |
|---|---|
| Browser boundary Python (proxy authorization, CONNECT, methods, attestation, lifecycle, identity, grant limits) | 53 passed |
| Browser scope resolver + caller-override integration (TS) | 23 + 4 passed |
| Strict-mode Python | 21 passed |
| Python egress/scope/policy regression (14 files) | 352 passed |
| Python tool runner / verification agent / grouping (4 files) | 67 passed |
| Python generated-tool verification (all tools) | 543 passed, 52 skipped, 2 order-dependent failures in the full file; every pip-audit test passes in isolation |
| Real-Chromium adversarial suite (including a host-grant session) | 12 passed |
| TS browser unit + verify/workflow/CLI + production integration (29 files) | 428 passed |
| MCP | 45 passed |
| Typecheck / ruff / oxlint | clean / clean / 0 errors |

### 12.7 The browser resolver uses the validator's authorization decision

`resolveBrowserScope()` previously authorized the target only when the configured
mode was `allowlist`. `TargetValidator.validateTarget()`, however, also rejects a
nonmatching target when `allowed_targets` is non-empty in `warn` and `open` mode.
The resolver could therefore add the engagement target's `host:port` entry for a
target the validator would refuse.

The static half of `validateTarget()` (length, scheme, fail-closed, blocked,
allowlist) is now `TargetValidator.authorizeTarget()`, with no network I/O.
`validateTarget()` calls it and adds the DNS reachability note; the browser
resolver calls the same method before `hostEntryFor()` is computed. The rule is
now one rule:

* `fail_closed` denies every browser target;
* a blocked pattern always wins, even when the target also matches the allowlist;
* `allowlist` mode denies non-matches, and a configured-but-empty list denies all;
* `warn` and `open` deny non-matches when a non-empty allowlist exists, matching
  the existing validator behaviour (no validator semantics were changed);
* an unconfigured scope keeps its legacy fail-open behaviour.

A denied target never reaches the final entry list: the resolver throws before
`hostEntryFor()` runs, so neither the supervisor nor the engine is given an
entry for it. `verifyCommand` and `WorkflowRunner.verifyEngagement` both send
their `targetUrl` override through this resolver, and tests prove an override
outside the allowlist is refused before a browser session is opened.

### 12.8 Session identity, not just PID and port liveness

PID existence and a successful TCP connect to the recorded port can both survive
reuse: a recycled PID or an unrelated service on the port would keep an old
session `ENFORCED`. The registry now records:

* `supervisor_start` / `browser_start`, the process creation time (Linux
  `/proc/<pid>/stat`, macOS `ps -p <pid> -o lstart=`), compared on every read;
* `proxy_marker`, a random per-run value the proxy returns from its health
  endpoint only when the probe presents that marker.

A mismatch demotes the session to `FAILED`/`lost` with a specific reason. The
marker is a liveness capability, not an authorization secret: it never grants
egress, and health has no egress effect. When a token is unavailable (older
record, unsupported host) the existing PID/port checks still apply, so the check
degrades to the previous evidence rather than claiming more.

### 12.9 Grant types, CONNECT, and refusing to widen a narrow permission

The previous correction made the resolver ask the operator's authorization
decision before adding anything. It still added `host:port` for the engagement
target, which could turn a narrow entry into a host-wide tunnel grant:

| Operator entry | What it grants | Authorizes an opaque CONNECT tunnel? |
|---|---|---|
| `app.example` | host, any scheme, any port, any path | yes |
| `app.example:443` | host, any scheme, only port 443 | yes, only 443 |
| `*.app.example` | one label under `app.example`, any scheme/port | yes, matching one label |
| `*example*` (explicit glob) | whatever the pattern matches | yes (the operator wrote a wildcard) |
| `https://app.example` | HTTPS + host + 443 + any path | **no** — names one scheme |
| `https://app.example/safe` | HTTPS + host + 443 + that path | **no** — names one scheme and path |

The browser resolver now passes a configured allowlist through unchanged. It
never adds `host:port` for the engagement target when the operator stated a
list. Before a session starts it looks for a scheme-agnostic entry that matches
the engagement target's host and port (mirroring the workers'
`EgressAuthority._tunnel_eligible()`); if there is none, it refuses with an
error that names the required entry:

```
the engagement target https://app.example:443 is authorized by the operator's
scope, but not in a form that can authorize an opaque browser CONNECT tunnel.
... Add the scheme-agnostic grant "app.example:443" (or "app.example") ...
```

**Why the browser cannot enforce a path over HTTPS.** Chromium sends HTTPS
through the proxy as `CONNECT host:port`; TLS is end-to-end between Chromium and
the server. The proxy sees ciphertext and cannot read the path, the method, or
the scheme inside. A path-specific grant (`https://app.example/safe`) therefore
cannot control a tunnel: the same TCP tunnel can carry `/admin`, another
scheme, or WebSocket. Accepting it by guessing `https` from the port would grant
more than the operator wrote. The correct outcomes are an explicit
scheme-agnostic host grant, or no confined browsing for that target. This
report does not claim path-level enforcement over encrypted HTTPS.

A host grant keeps its restrictions: `app.example:443` does not cover 8443, a
blocked pattern still wins, and one-label wildcards do not match deeper labels.
The workers' CONNECT path independently enforces the same rules and journals a
denial (existing tests cover origin/path entries, wrong ports and wrong labels).

**Unconfigured scope is deliberately unchanged but labelled.** With no
allowlist, the documented fail-open behaviour remains: the engagement target's
`host:port` is the entry. The resolved scope records
`authorization: "unconfigured-target"` and `targetSource: "engagement" |
"override"`, so the target-derived entry is never presented as an operator
grant. A caller override is still verified against `authorizeTarget()` first;
it cannot widen a configured operator entry because the configured branch never
consults the target for authorization.

The TypeScript validator also learned to compare a port-scoped entry
(`app.example:443`) against the target's `host:port` (including a scheme's
default port), so the grant in the table above can actually match. This aligns
it with the Python permission parser; it does not widen any host-only entry.

Bracketed IPv6 entries are first-class in the same parser: `[2001:db8::1]` and
`[2001:db8::1]:8443` parse as host grants, malformed brackets are rejected
rather than guessed, and the comparison strips brackets on either side. CIDR
entries (`127.0.0.0/8`, `2001:db8::/32`) are matched by a shared
`shared/ip-cidr.ts`, used by both the target validator and the browser resolver,
so an address-range grant is satisfied the same way the workers' `_match_cidr`
satisfies it.

### 12.10 Regression coverage for grant narrowing

Resolver tests (TS): explicit host grant succeeds and the entry list is passed
through with no synthetic `host:port`; a host-and-port grant authorizes only
that port; an origin-only grant is refused with the scheme-agnostic message; a
path grant is refused; an override cannot widen an origin grant; a blocked
target is still denied; one-label wildcards keep their limit; the resolved list
is never broader than the operator's; an unconfigured override is labelled
target-derived.

Integration tests (TS): `verifyCommand` and `WorkflowRunner.verifyEngagement`
refuse an origin-only grant for the engagement target and refuse an override,
before any browser session is started.

Python tests: host grants authorize CONNECT (and the journal records
`scheme: "tcp"`), a `host:port` grant does not authorize another port, a
one-label wildcard does not authorize a deeper label, and origin/path grants are
denied with a journaled denial and no connection to the target. TS tests cover
bracketed IPv6 host/host:port grants, bracket-aware rejection of malformed
entries, and IPv4/IPv6 CIDR grants in both the validator and the tunnel check.

Real Chromium: a host-level `127.0.0.1:port` operator grant launches through
`openManagedBrowser`, is attested, and navigates with the operator's entry list
unchanged.
