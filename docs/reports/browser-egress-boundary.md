# Browser egress boundary: strict enforcement for Argus-managed Chromium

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
| 3 | OS boundary active | confined probe: 9 direct egress attempts all `EPERM` |
| 4 | Traffic forced through boundary | canary nonce delivered only by the proxy; `proxy_traffic` requires `canary_hits ≥ 1` and `requests_seen ≥ 1` |
| 5 | Bound to engagement and scope | `engagement_id` and a SHA-256 of the normalized rules are in the attestation; the driver refuses a mismatch |
| 6 | Authorization via existing policy | every proxied destination goes through `EgressAuthority` |
| 7 | Durable journal operational | journal probe at prepare **and again** at finalize; failure = refusal |
| 8 | Bypass attempts blocked | the confined probe battery above |

The TS driver re-verifies before use (`verifyBrowserEgress`): live `/attest` response must match
run id, engagement, nonce and checks; the command line must still match; the record must not be
expired. `strict egress` refuses `launch()` without a confined session and refuses `navigate()`
when the verified attestation is absent or expired.

## 5. Platform behaviour

| Platform | Status | Reason |
|---|---|---|
| macOS | `ENFORCED` (when attested) | `sandbox-exec` applies a network-only Seatbelt profile inherited by all Chromium children. |
| Linux | `UNSUPPORTED` | The existing Seccomp filter denies `socket(2)` outright. A browser that cannot create a socket cannot reach an Argus proxy; BPF cannot filter `connect()` addresses. Strict mode fails closed rather than downgrading. |
| Others | `UNSUPPORTED` | No confinement mechanism. |

Capability states are unchanged in vocabulary; the browser entry is now derived from the
runtime registry (`runtime/browser_egress_state.py`) rather than hard-coded, and cannot be
`ENFORCED` unless a completed attestation set it.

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

Run with local controlled servers only (no external targets).

Python (`argus-workers/tests/test_browser_egress_boundary.py`, 23 tests): profile shape; real
Seatbelt probe of 5-9 direct destinations; in-scope allow with journal lifecycle; out-of-scope
denial with sentinel hit count unchanged; token required; direct IP/private/loopback/metadata/IPv6
denials; DoH/alternative resolver destinations denied; DNS-rebinding answer (authorized name →
loopback) denied before dialling; canary returns only the nonce; control endpoints unreachable as
proxied targets; **journal failure refuses an in-scope connection**; env var cannot attest;
unsupported platform fails closed (UNSUPPORTED); missing engagement fails closed; offline journal
fails attestation; prepared launch is not `ENFORCED`; finalize without a browser is refused;
closed proxy leaves no egress path.

JS/real Chromium (`Argus-Tui/packages/opencode/test/argus/browser-egress/boundary.e2e.test.ts`,
11 tests, `bun run test:browser-egress`): attestation is real and the process argv matches;
in-scope navigation loads through the proxy; out-of-scope top-level navigation gets the proxy's
403 and the sentinel receives **0** connections with a durable denial; fetch/XHR/img/script/
stylesheet/iframe likewise (0 hits + journal denial); direct IP, `[::1]`, private, AWS/Alibaba
metadata and DoH refused (0 hits + journal denial); WebSocket **attempted by the browser**, never
reaches the server (0 upgrade attempts), and the denial is in the journal; form submission
blocked; redirect hop blocked; service worker (registered + controller established, real fetch
event) blocked; a SIGKILLed browser invalidates the attestation; the engine launches strict,
navigates in scope, and refuses once stopped.

Observed results (this machine, macOS):

| Suite | Result |
|---|---|
| `pytest tests/test_browser_egress_boundary.py` | 23 passed |
| `pytest` egress authority/audit, policy, target egress, verification HTTP (7 files) | 115 passed |
| `pytest` scope/engagement-policy/aee recheck (6 files) | 186 passed |
| `bun test test/argus/browser-egress` | 11 passed |
| `bun test test/argus/unit/browser` | 215 passed |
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
| UDP DNS, QUIC, STUN | EPERM in the confined probe |
| Service worker fetch | Blocked; journal denial |
| Proxy/broker unavailable | No direct path; confined probe still EPERM; strict refuses |
| Audit journal unavailable | In-scope connection refused; attestation FAILED |
| Browser crash | Attestation no longer verifies |
| Env spoof (`ARGUS_BROWSER_EGRESS_ENFORCED=1`) | Report stays `PARTIAL`; engine refuses |
| Unconfined/attached browser | Strict mode refuses; no fallback exists |

## 9. Remaining limitations

* **macOS only.** Linux strict browser egress is `UNSUPPORTED` (Seccomp socket deny cannot coexist
  with a proxy-routed browser). This is a stated limitation, not a downgrade.
* **HTTPS tunnels are opaque.** Method, path and status inside `CONNECT` are not visible; only
  destination authorization and connection-level facts are journaled.
* **Per-process guarantee.** Enforcement covers the browser launched through the wrapper. An
  attached user Chrome is not covered and is refused in strict mode.
* **SIGKILL of the supervisor** can orphan the browser. stdin close/SIGTERM/SIGINT/SIGHUP clean up
  (the supervisor kills the browser after re-checking that the PID still uses the profile); only
  an uncatchable kill leaves an orphan, which the Seatbelt profile still confines until it exits.
* **Chrome background traffic** (e.g. `clients2.google.com`) is denied and journaled as denials;
  it is not suppressed, so the journal is noisy rather than silent.
* **No network-namespace isolation.** The boundary is Seatbelt + forced proxy, not a separate
  network namespace; that is sufficient to deny the browser egress, and was chosen because it
  needs no elevated privileges.

## 10. Conditions required before reporting `ENFORCED`

All of the following must hold simultaneously, for the current process and run:

1. macOS with a working `sandbox-exec`;
2. an engagement id and a normalized scope (fingerprint recorded);
3. the confined probe returns `EPERM` for every direct egress attempt (IPv4/IPv6/UDP/QUIC/STUN);
4. the journal accepts an `attempted` + `denied` record at prepare **and** at finalize;
5. a browser launched by this run's wrapper is alive, and its recorded PID/argv and live `ps`
   line both name the dedicated profile and the forced proxy;
6. the attestation proxy has carried the browser's canary request and at least one proxied
   request;
7. the TS driver's live re-verification (run id, engagement, nonce, checks, command line, expiry)
   passes.

If any condition fails, the supervisor reports `FAILED` and strict mode refuses browser
execution. There is no path from an environment variable to `ENFORCED`.

## 11. Production readiness

The boundary is demonstrable on macOS and covered by the adversarial suite. Before production:
wire `startBrowserEgress()` into the workflow runner/CLI that currently constructs
`PlaywrightEngine` (so strict runs always carry a confined session), add a Linux
network-namespace or equivalent story if Linux strict browser work is required, and decide how
long per-run browser directories are retained (they contain only the launcher, profile marker and
Seatbelt profile; no credentials are written).
