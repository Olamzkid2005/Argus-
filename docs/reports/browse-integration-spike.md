# OpenCode Browse Integration Spike

Branch: `feat/browse-integration-spike`
Starting master SHA: `5101d344410a4155a0ea660b83a517702dc0f761`
Scope: prove a real integration of the installed Browse MCP server into Argus, and
establish what Browse can and cannot become for Argus's verification stack.

Everything below was executed on this machine. Nothing is an architecture proposal
unless it is labelled **Recommended**.

---

## 1. Verified Browse installation and connection

Verified by reading the binary, its config, the relay, and by connecting through
Argus's own MCP client.

| Item | Value |
| --- | --- |
| Executable | `~/.local/bin/browse` |
| Version | `0.4.0` (`browse --version`) |
| Relay | `http://127.0.0.1:19988`, responds `HTTP 200` |
| Relay reported version | `0.4.0` |
| Extension pairing | `pairingState: "connected"`, `connected: true`, `browserConnected: true` |
| Protocol | `protocolVersion: 3`, `protocolCompatible: true`, `protocolLegacy: false` |
| Browser | `chrome-macbook-pro` (Chrome on MacBook-Pro), `driver: cdp` |
| User config | `~/.config/opencode/opencode.jsonc` |

Browse was **not** reinstalled and the Chrome pairing was **not** touched. No relay
token, pairing key or other credential appears in this report or in any log it cites.

## 2. Argus MCP configuration compatibility findings

### 2.1 Format Browse writes

Browse registers itself one level deeper than Argus expects:

```jsonc
{
  "mcp": {
    "servers": {
      "browse": {
        "type": "local",
        "command": ["/Users/<user>/.local/bin/browse", "mcp"],
        "cwd": "/Users/<user>",
        "pool": true,
        "environment": { "OPENCODE_BROWSER_RUNTIME": "auto-update" }
      }
    }
  }
}
```

The `environment` map contains one non-secret runtime switch; its values are not
reproduced here.

### 2.2 Format Argus accepts

`packages/core/src/v1/config/config.ts:99` declares `mcp` as a **flat** record:

```ts
mcp: Schema.optional(
  Schema.Record(Schema.String, Schema.Union([ConfigMCPV1.Info, Schema.Struct({ enabled: Schema.Boolean })])),
)
```

`packages/core/src/v1/config/mcp.ts` defines `Info` as a `Local | Remote` union
discriminated on `type`. `Local` accepts `type`, `command`, `environment`,
`enabled`, `timeout`. There is no `servers` key and no nesting anywhere in the
schema, the MCP manager (`packages/opencode/src/mcp/index.ts`), or the CLI
(`packages/opencode/src/cli/cmd/mcp.ts`, whose `configuredServers()` iterates
`Object.entries(config.mcp)`).

### 2.3 Same global configuration directory

Yes. `packages/core/src/global.ts` sets `config = path.join(xdgConfig, "opencode")`,
i.e. `~/.config/opencode`, and `loadGlobal()` reads `config.json`, `opencode.json`
and `opencode.jsonc` from it. Argus and Browse write to the **same directory**, so
the only incompatibility was the shape, not the location.

### 2.4 Was the installed Browse server recognized?

**No.** Decoding the real user config produced:

```
path: ["mcp","servers"]
message: Expected { "type": "local", ... } | { "type": "remote", ... },
         got {"browse":{"type":"local","command":[...],"cwd":"...","pool":true,...}}
path: ["mcp","servers","enabled"]
message: Missing key
```

Argus read `servers` as the *name of a server* and then failed to type it.

### 2.5 What was silently rejected — and why it mattered more than Browse

This was the significant finding. `Config.getGlobal` wraps loading with:

```ts
loadGlobal().pipe(
  Effect.tapError((error) => Effect.sync(() => log.error("failed to load global config, using defaults", …))),
  Effect.orElseSucceed((): Info => ({})),
)
```

A decode error is **not** scoped to the offending entry: the entire configuration
fails to load, so unrelated MCP servers and the `argus-local-qwen3-8b` provider
become unavailable with it. That is a pre-existing all-or-nothing failure mode; the
Browse nesting merely triggered it.

> **Correction (config loader resilience follow-up).** The paragraph above originally
> claimed the loader fell back to defaults and silently dropped the file. That is
> wrong. `ConfigParse.schema` throws synchronously inside the loader's effect
> generator, so a decode failure is a **defect**, and `Effect.orElseSucceed` only
> recovers typed failures — it never runs here. The observable behaviour is a hard
> `Service not found`/`ConfigInvalidError` failure of the whole load, not a silent
> fallback. See `docs/reports/config-loader-resilience.md`.

### 2.6 The fix

`packages/opencode/src/config/config.ts` — `normalizeLoadedConfig()` now calls
`normalizeMcpServers()`, which flattens `mcp.servers.*` into the `mcp` map:

- Both shapes keep working; flat entries win over nested duplicates (with a warning),
  so an explicit Argus config is never overridden by a tool's own section.
- A non-record `mcp.servers` value is left untouched so the schema still reports a
  real error instead of quietly inventing a server called `servers`.
- It runs in `loadConfig`, so it applies to global, project and managed configs.
- The user's file is **not** rewritten; the flattening is in-memory only.

`cwd` and `pool` on the Browse entry are not part of `Local` and are ignored. Argus
spawns local MCP servers with `cwd = InstanceState.directory`
(`mcp/index.ts:428`), so Browse's declared `cwd` is not honoured. Browse connects and
works regardless (verified below), so no schema addition was made.

## 3. Actual Browse tools discovered through Argus

Discovered at runtime with `client.listTools()` on Argus's MCP client — not from
documentation. **26 tools**:

```
status, tabs, handoff, demonstrate, settings, navigate, snapshot, click, fill,
type, press, select, hover, drag, scroll, eval, wait_for, dialog, upload, emulate,
webmcp, screenshot, screenshot_diff, network, console, recording
```

The brief's list of 14 is a subset; the live server also advertises `demonstrate`,
`settings`, `select`, `hover`, `drag`, `scroll`, `eval`, `dialog`, `upload`,
`emulate`, `webmcp` and `screenshot_diff`.

`MCP.Service` exposes them to the agent as `browse:<name>`, e.g. `browse_navigate`
after name sanitisation in `session/tools.ts`.

## 4. End-to-end Argus browser smoke test

Run through Argus's own MCP client (`MCP.Service` → `clients().browse` →
`callTool`), against `https://opencode.ai` only.

| Step | Result |
| --- | --- |
| Connect | `status` → `pairingState: connected`, relay `0.4.0`, `extension.connected: true` |
| List tabs | `tabs {action:"list"}` → `{"tabs":[]}` (no agent tabs yet) |
| Navigate | `navigate` → `status: 200`, `from: about:blank`, final URL `https://opencode.ai/` |
| Page title | `OpenCode | The open source coding agent for any model` |
| Snapshot | 5,903-character outline (`heading "The open source coding agent"`, 19+ controls) |
| Screenshot | `image/png`, 321,188 base64 chars |
| Network | capture started/stopped: 1 exchange, `GET https://opencode.ai/`, 340 ms, request headers present |
| Console | 1 entry from `/_build/assets/entry-*.js` |
| Cleanup | tab closed via `tabs {action:"close"}` |

`argus mcp list` also reports Browse as `✓ browse connected`, alongside
`✓ rea connected` and `vision` (which fails on its own 30 s startup, unrelated to
this work — see §9).

## 5. Is Browse available to the Python autonomous assessment worker?

**No, and not by configuration.** The two surfaces are architecturally separate:

| Surface | Transport | Can it invoke Browse? |
| --- | --- | --- |
| OpenCode session / primary agent | `MCP.Service` → `session/tools.ts` | **Yes** (verified) |
| Argus LLM planner (`src/argus/planner`) | `WorkersBridge` → Python | No |
| Workflow executor (`workflow-runner.ts`) | `WorkersBridge` → Python | No |
| Python ReAct agent (`agent_loop.py`, `agent/`) | in-process Python tool registry | No |

The reason is that `argus-workers` contains an MCP **server**, not an MCP **client**:
`mcp_server.py` + `mcp_transport.py` implement a bespoke line-delimited JSON-RPC
server that *exposes* Argus tools to TypeScript, and `tools/mcp_bridge.py` registers
tools from `tool_definitions.py` into it. There is no MCP client SDK dependency, no
`ClientSession`, no `stdio_client` and no external-server registry anywhere in the
worker. `WorkersBridge` (`src/argus/bridge/mcp-client.ts`) simply spawns
`python mcp_server.py` and speaks to it directly, so it can never see a server that
Argus's MCP manager connects to.

Making Browse reachable from the assessment loop therefore requires a deliberate
decision, not a config edit. The smallest options, in order of increasing cost:

1. **Route agentic browser steps through the OpenCode agent**, which already has
   Browse, and let the executor call those steps (no new browser client).
2. **Add an MCP client to the worker** (official SDK or a small stdio JSON-RPC
   client reusing `mcp_transport.py` conventions), reading the same `mcp` config.
3. Proxy Browse calls through a new worker tool that shells into Argus's MCP layer.

**Recommended:** option 2 only if Browse is adopted for verification (§6), since
option 1 keeps browser actions inside a surface whose tool registry the planner does
not control today.

## 6. Browser verifier migration compatibility matrix

Existing implementation: `packages/opencode/src/argus/browser/` (Playwright,
TypeScript) and `argus-workers/tools/scripts/playwright_*.py`. Every verifier depends
on `BrowserEngine` (`engine.ts:97`) — `launch`, `createContext`, `navigate`,
`observe`, `captureScreenshot`, `close` — plus HAR capture gated by evidence policy
(`captureHar` / `harDir`).

| Verifier | Current implementation | Required browser capability | Browse equivalent | Missing capability | Difficulty | Security implications |
| --- | --- | --- | --- | --- | --- | --- |
| **BOLA identity separation** (`verifiers/bola.ts`, 3 × `createContext`) | Two isolated Playwright contexts with separate cookie jars/storage state; user A fetches user B's object, both responses captured to HAR | Multiple fully isolated browser contexts, per-context cookie/credential jars, concurrent sessions | **None.** Browse drives tabs in the operator's single Chrome profile; all tabs share one cookie jar. No context/profile/incognito creation tool | Identity isolation. `handoff` can only ask a human to sign in to the *same* profile | **Blocked.** Not achievable without profile-level fan-out | Would collapse the two-identity proof into one session: a "cross-user" read becomes indistinguishable from a same-user read. Must not be migrated |
| **XSS nonce execution** (`verifiers/xss-probe.ts`, 5 × `addInitScript`) | `exposeBinding` + `addInitScript` installed on the context **before first navigation**; a report is only accepted if it arrives for that run's nonce from that context | Pre-navigation script injection, native→page binding, context pinning | `eval` (post-load only), `console` capture, `dialog`, `screenshot` | No pre-navigation init script and no binding. Reflected/stored XSS fires during load, before any `eval` can install a hook | **Blocked** | The nonce binding is the proof that execution happened *now*, not a replay of previously observed output. Emulating it with `eval` weakens the proof, which the brief forbids |
| **SSRF** (`verifiers/ssrf.ts`, `page.evaluate`) | In-page `fetch` from the target origin, HAR records the resulting outbound request | Script execution in page origin + observation of outbound requests | `eval` (expression with `await`, returns JSON) + `network` capture (**started before** the action) | Request interception/fulfilment: no way to observe a request before it leaves, or to stall it | **Easy–moderate** | Closest fit. Caveat: Browse egress is not confined (§7), so an SSRF probe through Browse escapes Argus's own boundary controls |
| **JWT validation** (`verifiers/jwt.ts`, `setExtraHTTPHeaders`) | Re-signs/mutates a token and injects it via extra HTTP headers on the context, then compares authorized vs unauthorized responses | Arbitrary per-request header override, independent of page state | No header-override tool (`emulate` covers UA/viewport/geo/tz only) | Header injection. Workaround is page-side `fetch` with headers via `eval`, which changes the request vector (CORS, no cookies unless same-origin) | **Moderate** | Header-level assertions (`Authorization: Bearer <mutated>`) lose fidelity when forced through page `fetch`; cookie-auth coverage changes materially |
| **LFI / path traversal** (`verifiers/lfi.ts`) | Navigate to crafted path, observe status/body/headers via HAR | Navigation, response status/headers/body, redirect chain | `navigate` (returns `status`, `from`, final `url`, `title`), `network` capture, `snapshot` | Response **body** for non-HTML payloads is limited; no HAR file on disk | **Easy** | Low. Evidence must be re-derived from `network` exchanges rather than a HAR file (§6.8) |
| **Privilege escalation** (`verifiers/priv-esc.ts`, 2 × `createContext`) | Low-privilege vs high-privilege sessions, cross-context comparison | Same isolation requirement as BOLA | **None** | Two independent identities | **Blocked** | Same as BOLA: single shared cookie jar makes role escalation unprovable |
| **Secrets in page** (`verifiers/secrets.ts`) | Snapshot/DOM text scanning | DOM/text extraction | `snapshot`, `eval` | — | **Easy** | Low |

### 6.8 Evidence: screenshots, HAR, network, chain of custody

| Requirement | Current | Browse | Assessment |
| --- | --- | --- | --- |
| Screenshot | Playwright `page.screenshot` → `Buffer` | `screenshot` → base64 PNG/JPEG/WebP, plus `screenshot_diff` with pixel deltas | **Equivalent, better** (`screenshot_diff` has no Playwright counterpart here) |
| HAR | Playwright `recordHar` → HAR file parsed by `evidence/har-parser.ts` | `network` capture: per-tab, structured `exchanges[]` with request/response headers, timing, bodies (size-capped) | **Partial.** Semantically close but not a HAR file, must be started *before* the action, and is memory-resident |
| Console | Playwright `page.on("console")` | `console {action:"start"|"read"|"stop"}` | **Equivalent** |
| Video | Playwright `recordVideo` | `recording` → `.mkv`/`.webm`/`.mp4` via CDP screencast | **Equivalent** |
| Provenance / chain of custody | `evidence/custody.ts` (`packageProvenance`), `evidence/hash.ts` (sha256 / HMAC-SHA256), `evidence/signing.ts` (`ARGUS_EVIDENCE_HMAC_KEY`) | Artifacts arrive in-process over MCP, so hashing/signing still applies unchanged | **Preserved.** Browse adds no attestation: the relay and the user's Chrome sit outside Argus's trust boundary, so provenance still attests "Argus received this", not "this browser produced this" |

**Preserved invariants:** `ProofStatus` (`verifiers/proof.ts`) is untouched — only a
verifier that observed the exploit may return `reproduced`, and evidence-policy gates
(`captureHar`, `captureVideo`) remain mandatory. No verifier was modified.

**Net migration verdict:** LFI, secrets, and SSRF (with caveats) are migratable, plus
screenshots/console/video evidence capture. BOLA, privilege escalation and nonce-based
XSS are **not** migratable to Browse as it exists in 0.4.0, because Browse has no
isolated-context model and no pre-navigation script injection. Those must stay on
Playwright.

## 7. Security gaps and required independent enforcement

Browse must not become the enforcement point. Verified behaviours:

| Control | Observed | Gap |
| --- | --- | --- |
| Out-of-scope **navigation** | **Enforced.** `navigate` with `allowedOrigins:["example.com"]` to `opencode.ai` → *"browse blocked navigate: tab … has a domain allowlist and opencode.ai is not in the allowed origins"* | None for top-level navigation; but the allowlist is per-tab and chosen by the caller, i.e. by the same code being constrained |
| Allowlist persistence | **Enforced.** A later `navigate` on that tab to `example.com` was blocked with the same message | Good |
| **Page-initiated fetch/XHR** | **NOT enforced.** After navigating inside the allowlist, `eval 'fetch("https://example.com/", {mode:"no-cors"})'` returned `"FETCH-ALLOWED"` | **Critical.** An in-scope XSS'd or malicious page can exfiltrate to any origin. The allowlist governs navigation only |
| Redirects | Not independently verified in this spike | Needs an owner; nothing in Argus checks Browse's final URL against engagement scope |
| WebSockets | No control found | Same class of gap as page-initiated fetch |
| Authenticated browser sessions | Browse uses the operator's **real** Chrome profile | Cross-engagement contamination and personal-account exposure are one `navigate` away |
| Cross-engagement session isolation | **None.** Tabs share one cookie jar; settings expose `idleMinutes`/grouping, not isolation | A session established for engagement A is visible to engagement B |
| Egress enforcement | Browse's traffic never passes through Playwright route interception or any Argus proxy | `engine.ts` already reports `browserBoundaryEnforced()` = false ("Playwright route interception is not [an OS-level boundary]"), so the browser path is already PARTIAL. Browse makes it *less* visible, not more |
| Cleanup / resource ownership | The browser belongs to the user; Argus owns only tab handles and `idleMinutes` | Argus cannot guarantee teardown; abandoning tabs leaves engagement artifacts open |
| Credentials in scope | `fill` and `demonstrate` explicitly do not record password values | Acceptable |

**Independent enforcement required before any engagement use:**

1. **Argus-side egress boundary** (OS-level or proxy) — the only real control. Page
   fetches, WebSockets and redirects must be covered by it, not by `allowedOrigins`.
2. **Scope check at every navigation *and* before every `eval`** — the engagement
   scope guard (`browser/scope-guard.ts`) is currently bound to Playwright; Browse
   needs the same first-party check, not Browse's allowlist.
3. **Forbid authenticated-profile use for client engagements** — otherwise every
   finding is contaminated by the operator's own cookies and account state.
4. **Session isolation** — either a dedicated profile per engagement or refusal to
   run multi-identity verifiers through Browse.
5. **Tab/resource reclamation** with an Argus-owned finaliser.

No vulnerability testing or authenticated-site interaction was performed in this
spike; the only target touched was `https://opencode.ai`.

## 8. Files changed and why

| File | Change | Reason |
| --- | --- | --- |
| `Argus-Tui/packages/opencode/src/config/config.ts` | +`normalizeMcpServers()` called from `normalizeLoadedConfig()` | Flatten `mcp.servers` into the flat `mcp` map so Browse is recognized and the rest of the file is no longer discarded |
| `Argus-Tui/packages/opencode/test/config/config.test.ts` | +5 tests | Nested shape, coexistence with flat entries, direct-wins precedence, malformed value still errors, project-level config |
| `Argus-Tui/packages/opencode/test/mcp/discovery.test.ts` | new | Asserts a `mcp.servers` server is connected and its tools discovered by the real MCP client |
| `Argus-Tui/packages/opencode/test/mcp/fixtures/stdio-server.ts` | new | Dependency-free stdio MCP fixture (one tool) so discovery does not depend on Browse |
| `Argus-Tui/packages/opencode/test/mcp/fixtures/discovery-runner.ts` | new | Runs the real client in a clean process (sibling tests mock the MCP client module) |

Not touched: `src/argus/browser/**`, Playwright dependencies and `argus-workers/**`.
`HANDOVER-pr89.md` was already untracked before this work and is left alone.
(Update 2026-12-14: that untracked file was deleted on request. Nothing was
committed, so no tracked change came from it.)

## 9. Tests executed and results

| Command | Result |
| --- | --- |
| `bun run typecheck` (`packages/opencode`) | **PASS**, clean |
| `bunx oxlint` on changed files | **0 errors**, 4 warnings (one documented cast in test code, three pre-existing) |
| `bun test --timeout 30000 test/mcp test/config` | **230 pass, 3 skip, 0 fail** (14 files) |
| `bun test --timeout 30000 test/argus/unit/browser*` | **210 pass, 0 fail** (17 files, verifiers untouched) |
| Live `argus mcp list` | `✓ browse connected`, `✓ rea connected`, `vision failed` (30 s startup timeout) |
| Live Argus MCP smoke test (§4) | all 9 steps OK |

Notes:
- `test/mcp` + `test/config` must be run with the repo's configured
  `--timeout 30000`. At bun's 5 s default, `remote well-known config can use
  FetchHttpClient layer` flakes (it takes ~5.16 s in isolation); it also passes on
  clean master with the 5 s default, so it is pre-existing timing sensitivity, not a
  regression.
- `vision` failing is independent of this work: it is a Python server that exceeds the
  30 s MCP handshake timeout on this machine. It previously failed *invisibly* because
  the whole config was being dropped.
- Discovery runs in a child process because `oauth-browser.test.ts` replaces
  `@modelcontextprotocol/sdk/client/index.js` with `mock.module`, which leaks across
  files in one bun run and would otherwise fake the transport.

## 10. Branch, commits and push status

- Branch: `feat/browse-integration-spike`
- Base: `5101d344410a4155a0ea660b83a517702dc0f761` (`origin/master`, fetched, 0 commits behind)
- Commits:
  - `7aa2f3e9` — `fix(config): accept the nested mcp.servers shape`
  - `53dbf1da` — `test(mcp): cover discovery through the real MCP client`
  - `dd4acdb1` — `docs(report): record the OpenCode Browse integration spike`
- Pushed to `origin/feat/browse-integration-spike`; remote head matches local. No
  force-push, no merge. PR link:
  `https://github.com/Olamzkid2005/Argus-/pull/new/feat/browse-integration-spike`

## 11. Recommended next implementation phase

1. **Harden the config loader (do this first).** The all-or-nothing global config
   discard is the root hazard: one malformed entry removed `vision`, `rea` and a
   provider without surfacing it. Make MCP entries fail per-entry with a visible
   error instead of dropping the file.
2. **Add an Argus-owned egress boundary** covering page-initiated `fetch`/XHR,
   WebSockets and redirects, then re-run the §7 probe with the boundary enabled. Until
   then Browse must stay out of engagement workflows, because `allowedOrigins` provably
   does not contain a compromised page.
3. **Adopt Browse narrowly, where it is strictly better:** screenshot /
   screenshot_diff evidence, console capture, LFI and secrets checks, and interactive
   recon on in-scope unauthenticated pages. Keep BOLA, privilege escalation and
   nonce-XSS on Playwright.
4. **Decide the worker question explicitly** (§5): either add an MCP client to
   `argus-workers` or route agentic browser steps through the OpenCode agent. Do not
   build a third browser registry.
5. **Only then** consider a dedicated per-engagement Chrome profile, which is the
   prerequisite for ever moving identity-separated verifiers to Browse.
