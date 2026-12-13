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

### 2.2 Capacity

* Python: `ARGUS_BROWSER_SLOT_CAPACITY` (default 100, maximum 1000) and
  `ARGUS_BROWSER_SLOT_OVERFLOW=queue|reject`.
* TypeScript: `BrowserSlotLimiter` reserves one slot before a supervisor
  starts and releases it in `stop()` on success, throw, timeout or fallback.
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
There is no unrestricted fallback in strict mode; a non-strict run on a
platform with no boundary continues only under the request guard and is never
reported `ENFORCED`.

## 7. Verification performed

All tests below ran on this macOS host (Darwin 24.6.0) unless stated.

| Suite | Command | Result |
|---|---|---|
| Slot isolation, capacity, redirects, CONNECT, 100 real proxies | `pytest tests/test_browser_slots.py` | 14 passed |
| Linux backend construction and probe classification | `pytest tests/test_browser_netns.py` | 3 passed, 1 skipped (real namespace needs Linux) |
| Existing browser boundary, strict mode, grouping | `pytest tests/test_browser_egress_boundary.py tests/test_strict_mode.py tests/test_test_grouping.py` | 75 passed |
| Slot and attestation TypeScript units | `bun test test/argus/unit/browser/slots.test.ts test/argus/unit/browser/egress-attestation.test.ts` | 11 passed |
| Browser/verify/workflow TypeScript units | `bun test test/argus/unit/browser test/argus/unit/verify test/argus/unit/workflow` | 378 passed |
| Real Chromium adversarial boundary | `bun run test:browser-egress` (existing suite) | 11 passed |
| Five real Chromium slots at once, different scopes | `bun test test/argus/browser-egress/slots-concurrency.e2e.test.ts` | 1 passed, 15 assertions |
| Production `verifyCommand` path | `ARGUS_PYTHON=python3 bun test test/argus/integration/browser-egress-production.test.ts` | 1 passed |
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
  reached the other server.
* **25, 50 and 100 simultaneous Chromium processes were not run on this host.**
  They are not claimed. The capacity limit itself is exercised at 100, and the
  proxy/authority isolation is exercised at 100, but browser-process resource
  use at those counts remains unmeasured here.

## 8. Platform status

| Platform | Status | Evidence |
|---|---|---|
| macOS | Implemented and verified | Seatbelt probe + real Chromium suites + 5-browser concurrency. |
| Linux | Implemented, **not verified on this host** | Launcher and probe are unit-tested and compile; the real-namespace test is skipped because this host is macOS. Linux must be verified on a Linux runner before claiming production readiness. |
| Other | Refused | `BrowserEgressUnsupported`; no silent proxy-only fallback. |

## 9. Remaining limitations

* Linux enforcement is implemented but unverified on real Linux hardware in
  this run. The exact blocker is the macOS-only host.
* 25/50/100 concurrent Chromium processes are not measured.
* HTTPS tunnels remain opaque; no path/method/body enforcement inside TLS.
* A SIGKILL of the supervisor can orphan a browser; the OS boundary still
  confines it until exit. Normal signals and stdin close clean the browser.
* On Linux, `--no-sandbox` is used because of the user namespace; network
  isolation does not depend on it.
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
