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
   must return `EPERM`, `ENETUNREACH` or `EHOSTUNREACH` for every direct
   IPv4/IPv6/TCP/UDP target. Any `allowed` result fails preparation.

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

All tests below ran on this macOS host (Darwin 24.6.0) unless stated.

| Suite | Command | Result |
|---|---|---|
| Slot isolation, capacity, redirects, CONNECT, 100 real proxies | `pytest tests/test_browser_slots.py` | 14 passed |
| Linux backend construction and probe classification | `pytest tests/test_browser_netns.py` | 3 passed, 1 skipped (real namespace needs Linux) |
| Existing browser boundary, strict mode, grouping | `pytest tests/test_browser_egress_boundary.py tests/test_strict_mode.py tests/test_test_grouping.py` | 75 passed |
| Slot, attestation and engine TypeScript units | `bun test test/argus/unit/browser/egress-attestation.test.ts test/argus/unit/browser/slots.test.ts test/argus/unit/browser/engine.test.ts` | 54 passed |
| Browser/verify/workflow TypeScript units | `bun test test/argus/unit/browser test/argus/unit/verify test/argus/unit/workflow` | 401 passed |
| Real Chromium adversarial boundary | `bun run test:browser-egress` | 12 passed |
| Five real Chromium slots at once, different scopes | `bun test test/argus/browser-egress/slots-concurrency.e2e.test.ts` | 1 passed, 16 assertions |
| Production `verifyCommand` path | `ARGUS_PYTHON=python3 bun test test/argus/integration/browser-egress-production.test.ts` | 1 passed |
| Real lint and typecheck | `python -m ruff check ...`; `bun run typecheck` | both exit 0 |
| Linux namespace, launcher, slot and orphan suites | `pytest ...` on Ubuntu 22.04 | 76 passed, 9 macOS-only skips |
| Real Chromium inside the Linux network namespace | `bun run test:browser-egress` on Ubuntu 22.04 | 10 passed, 2 macOS-only skips |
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
| Linux | Implemented and verified; **not production-ready** | Ubuntu 22.04 CI passed the real namespace probe, Linux launcher, SIGKILL orphan recovery, and 10 real-Chromium adversarial tests. Renderer isolation is disabled (`--no-sandbox`), and host filesystem/AF_UNIX sockets are not isolated. |
| Other | Refused | `BrowserEgressUnsupported`; no silent proxy-only fallback. |

## 9. Remaining limitations

* Linux network confinement, launcher, orphan recovery and real Chromium are
  verified on Ubuntu 22.04 in GitHub Actions. Renderer isolation is still
  disabled (`--no-sandbox`), so Linux remains **not production-ready**
  (section 12.3).
* 25/50/100 concurrent Chromium processes are not measured.
* HTTPS tunnels remain opaque; no path/method/body enforcement inside TLS.
* The launchers now fork a watchdog that kills the browser when the
  supervisor disappears (including SIGKILL). This was verified on macOS. The
  same mechanism is generated for Linux but has not run on Linux here, so
  Linux crash recovery is not claimed.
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
| Python browser, strict and grouping suites (macOS) | 110 passed, 2 platform skips |
| Linux namespace, launcher, slot and orphan suites (Ubuntu 22.04) | 76 passed, 9 macOS-only skips |
| TypeScript browser/verify/workflow units | 401 passed |
| Focused V2 attestation, engine and slot units | 54 passed |
| Real Chromium adversarial suite (macOS) | 12 passed |
| Real Chromium in the Linux network namespace (Ubuntu 22.04) | 10 passed, 2 macOS-only skips |
| Five-browser concurrency (macOS) | 1 passed; 25 processes, 1,910,876 KiB RSS, 64.5% CPU |
| `verifyCommand` production and mocked paths | 27 passed |
| Ruff and `bun run typecheck` | exit 0 |

The Linux job enabled unprivileged user namespaces and ran the actual
launcher and Chromium inside the namespace. The macOS-only skips on that job
are the Seatbelt tests and the five-browser concurrency test; they are not
counted as Linux passes. GitHub Actions terminal results are recorded in the
final engineering report.
