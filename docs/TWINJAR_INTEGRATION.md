# Twinjar Integration

Twinjar ([github.com/Sequester-AG/twinjar](https://github.com/Sequester-AG/twinjar)) is an
optional external capability for authenticated application reconnaissance and authorized
security testing. Argus integrates Twinjar as a local MCP server through its existing MCP
client, agent roles, engagement governance and evidence pipeline.

Argus does not reimplement browser authentication, traffic recording or request replay.
Twinjar owns those; Argus consumes them through MCP.

## What Twinjar provides

Twinjar records the real HTTP traffic of sites the operator explicitly shares from their own
Chromium browser, for several signed-in accounts (normal + incognito window), and lets an
agent replay or compare those requests using Twinjar's held sign-ins.

| Twinjar MCP tool | Argus tool id | What it does |
| --- | --- | --- |
| `status` | `twinjar_status` | Connected accounts, shared sites, sign-in freshness, send permission and recorded request count. |
| `connect_browser` | `twinjar_connect_browser` | One-time pairing code and extension instructions. |
| `list_requests` | `twinjar_list_requests` | Search recorded requests (account, site, method, status, type, text, regex). |
| `get_request` | `twinjar_get_request` | Read one recorded request and its response, with sign-ins hidden. |
| `send_request` | `twinjar_send_request` | Replay a recorded request or send a new one as an account, guest or signed out. |
| `compare_accounts` | `twinjar_compare_accounts` | Send one recorded request as every account and signed out, and compare the answers. |

Twinjar does **not** navigate or click in the browser. It records and replays HTTP traffic.
If browser automation is needed, use existing browser tools (Playwright, Chrome DevTools MCP)
separately.

## Prerequisites

- **Node.js 22 or newer** and **npx** on `PATH` for the MCP server process. Argus never silently
  changes the system Node.js installation.
- **Chrome, Edge, Brave or another Chromium browser, version 125+** and the Twinjar extension.
- Optional Twinjar environment variables (inherited from the process environment):
  `TWINJAR_PORT` (default `47321`, 127.0.0.1), `TWINJAR_HOME` (default `~/.twinjar`),
  `TWINJAR_SENDS_PER_MINUTE` (default `60`), `TWINJAR_IDLE_HOURS` (default `12`).

## Installation

1. Load the browser extension:

   ```sh
   npx twinjar extension
   ```

   This places the extension in `~/twinjar-extension`. Open `chrome://extensions`, enable
   **Developer mode**, click **Load unpacked** and select that folder. Keep the folder;
   Chrome loads the extension from it.

2. Pair the browser when asked by the agent (see below). Pairing is stored on the local machine
   (`~/.twinjar`), not in Argus configuration, logs, reports or evidence.

## MCP configuration

In Argus mode (`ARGUS_MODE=1`) Twinjar is **enabled by default** as an external MCP server with
the same entry the Twinjar README documents:

```json
{
  "mcp": {
    "twinjar": {
      "type": "local",
      "command": ["npx", "-y", "twinjar", "mcp"],
      "timeout": 60000
    }
  }
}
```

The default is merged into the effective configuration in `opencode.json` / `.opencode` /
global OpenCode config loading. An explicit `mcp.twinjar` entry always wins, so a custom command
(for example a full `npx` path) can be configured normally.

Disable it without touching the default entry:

```json
{
  "mcp": {
    "twinjar": { "enabled": false }
  }
}
```

Twinjar's local hub address and state directory can be moved with `TWINJAR_PORT` /
`TWINJAR_HOME` in the environment of the process that starts Argus.

Twinjar is **optional**: if the command is missing, the package cannot start or the MCP server
is disabled, Argus keeps working and unrelated MCP servers are unaffected. Each MCP server's
connection lifecycle and failure are isolated by the existing MCP client.

## Pairing and using the browser

1. In a session, the agent calls `twinjar_status`. An unpaired browser reports
   "No browser is connected yet."
2. The agent calls `twinjar_connect_browser` and shows the one-time code (valid 10 minutes).
3. Click the Twinjar icon in Chromium and enter the code.
4. Open the site, sign in, click the Twinjar icon and **Share** that site. Reload and use the
   site so requests are recorded.
5. For a second account, use an incognito window, sign in as the other user and share the site
   there too (Chrome requires **Allow in Incognito**).

`npx twinjar pair` prints a code outside an agent session; `npx twinjar status` and
`npx twinjar stop` are the standalone CLI equivalents. `stop` forgets recorded requests.

## How Argus agents use Twinjar

The existing agent roles carry the Twinjar instructions (no new roles were introduced):

- **recon** — availability and pairing (`twinjar_status`, `twinjar_connect_browser`) and
  read-only traffic inspection (`twinjar_list_requests`, `twinjar_get_request`). Recon never
  replays or compares accounts.
- **vuln-scan** — read-only traffic inspection alongside its scanners.
- **attacker** — all six tools. Scoped replay and account comparison are used to investigate
  IDOR/BOLA and authorization-difference hypotheses. Twinjar observations are hypotheses, never
  automatically verified findings.
- **verifier** — read tools plus approval-gated `twinjar_send_request` / `twinjar_compare_accounts`
  for independent reproduction. The verifier must reproduce a finding itself and capture
  evidence; it cannot rely on the attacker's Twinjar output.
- **reporter / code-refactor** — no Twinjar access.

Agents must check capability state before claiming Twinjar is usable. `argus-capabilities`
(`integrations.twinjar`) reports one of:

| State | Meaning |
| --- | --- |
| `not_installed` | Node.js 22+ or `npx` is missing (or Node is too old). |
| `not_configured` | No `mcp.twinjar` entry in the effective configuration. |
| `disabled` | Configured with `enabled: false`. |
| `server_unavailable` | MCP server failed to start/connect or is not connected. |
| `ready` | MCP server is connected and its six tools are discoverable. |

Browser pairing, shared sites and recorded-request count are Twinjar's own runtime state and are
reported by `twinjar_status` — not inferred from the MCP connection. Unavailable or failed
Twinjar tools are never listed or presented as executable.

## Governance and authorization

Twinjar runs through existing Argus controls; there is no parallel governance framework.

- **Engagement identity** — all traffic-reading and sending tools require a validated engagement
  binding on the session (`Session.metadata`). Identity never comes from model-supplied arguments,
  environment variables or a process-global pointer. `status` and `connect_browser` are setup
  calls and do not require an engagement.
- **Scope** — read tools are limited to the engagement target's host (`list_requests` without a
  `site` is scoped to the engagement target; results that reveal an out-of-scope target are
  withheld). Send/compare tools require the resolved request target to match the engagement
  target and pass the same explicit network egress allowlist as shell/webfetch
  (`security.scope` in `argus.config.yaml`, or `ARGUS_SCOPE_MODE=allowlist` +
  `ARGUS_ALLOWED_TARGETS`). A recorded request is resolved to its URL through Twinjar's
  read-only `get_request` before any send, so an out-of-scope request is never transmitted.
- **Twinjar send permission** — the operator controls *Agents may send* in the Twinjar popup:
  **Nothing** (read recordings only), **Reads** (default: GET, HEAD, OPTIONS) or **Anything**.
  Argus never changes or escalates this setting, never retries a refused call with a different
  method, and agents are instructed not to bypass a refusal. HTTP methods are not a safety
  guarantee: a GET can still change state, so state-changing testing still requires engagement
  authorization and recorded approval.
- **Agent approvals** — role permissions are enforced through the existing permission evaluator.
  The verifier's send/compare calls resolve to `ask` (approval required); the attacker role
  remains unrestricted as before, subject to the engagement scope gate and Twinjar's own
  permission.
- **Account separation** — account names are passed through to Twinjar unchanged; Argus never
  merges or reuses another account's session, and account identities are kept distinct in
  observations. Credentials and cookies are never requested from Twinjar.
- **Credential handling** — Twinjar masks sign-in cookies and tokens as `[hidden]` and holds the
  real values itself. Argus never requests or logs raw cookies/tokens, never writes them to
  reports or evidence, and redacts persisted observation text with the existing secret
  redaction rules. Twinjar masking is not a guarantee that every sensitive value is removed:
  recorded traffic is treated as potentially sensitive.
- **Data retention** — Argus does not copy or index recorded history. Only replay/compare
  actions inside an engagement produce a redacted observation log (see below).

## Investigation and evidence integration

Twinjar observations feed the existing workflow (reason → plan → execute → observe → react →
verify → capture evidence → report) through existing tools:

- Agents record hypotheses and discoveries with the existing `argus-intelligence` /
  `argus-collaboration` tools rather than inventing a new investigation engine.
- Successful `twinjar_send_request` and `twinjar_compare_accounts` calls inside a bound engagement
  are persisted through the existing `EvidenceCollector` as a redacted `log` artifact plus a
  package manifest with `source_tool: "twinjar"`, the engagement id, target URL and timestamp.
  The observation records request id, method, target endpoint, account context, request
  characteristics (override names only, never values), a redacted response summary and
  `verification_status: "observed"`. The verifier's runs record `phase: "verify"`.
- No finding is created or marked verified by Twinjar. Twinjar-derived candidates must still go
  through the existing verification gate and evidence requirements; only independent
  reproduction plus an evidence package supports a verified finding.
- Every Twinjar tool execution is visible in the normal session history/logs and in the
  engagement supervision activity telemetry.

## Status and troubleshooting

- Inside the TUI, use the `/mcps` dialog (or `argus-capabilities`) to see the `twinjar` server
  state. `argus doctor` includes a "Twinjar (optional)" check for Node.js 22+ and `npx`.
- The underlying OpenCode CLI also exposes the existing MCP management commands
  (`bun run src/index.ts mcp list` from `Argus-Tui/packages/opencode`).
- **`server_unavailable` / failed to start** — verify `node --version` (22+) and `which npx`;
  if `npx` is not on the PATH Argus inherits, configure `mcp.twinjar.command` with the full path
  (as Twinjar's README notes) or launch Argus from an environment where `npx` resolves.
- **"Port 47321 is used by another program, or by a Twinjar with another TWINJAR_HOME"** — stop
  the old process (`npx twinjar stop`) or set `TWINJAR_PORT` / `TWINJAR_HOME` consistently for
  the MCP server and the browser popup.
- **"Twinjar X is still running, and this is Y"** — stop the old hub with `npx twinjar stop`; the
  browser reconnects automatically, but recorded requests are forgotten.
- **No traffic listed** — check `twinjar_status`: the browser may be unpaired, no site shared,
  or recording not started from the popup. Reload the site after sharing so requests record.
- **A call is refused by Twinjar** — the popup may be set to *Nothing* or *Reads*; ask the
  operator to change it themselves. Argus never changes it.
- **Extension empty / not working** — rerun `npx twinjar extension` and reload the extension on
  `chrome://extensions`.

## Known Twinjar limitations

- Twinjar does not automate browser navigation; use browser automation tools separately.
- Requests are sent by Node.js (through the local hub), not by Chromium. Some sites bind a
  session to the original browser and may refuse replays or guests.
- Some sites tie sign-in to the browser it was made in; their cookies may not work outside it.
- WebSocket messages are not recorded.
- Credential masking may not catch every sensitive value; response bodies may be missing in some
  cases (for example while a password-manager box is present), and some bodies may be truncated.
- Chrome shows a "started debugging this browser" bar while recording; closing it stops recording.
- Recorded traffic is kept in Twinjar's local hub memory and is forgotten on `npx twinjar stop`.
