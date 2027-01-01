# Radiochron Integration

Radiochron ([github.com/sergii-ziborov/radiochron-mcp](https://github.com/sergii-ziborov/radiochron-mcp)) is an
optional external MCP capability for local Wi-Fi diagnostics and Bluetooth Low Energy (BLE) observation. Argus
integrates it through its existing MCP client, agent roles, engagement governance and evidence pipeline.

It is the safe macOS-friendly alternative for the diagnostic part of Aircrack-ng workflows. It is **not** an
active wireless attack tool: it cannot capture WPA handshakes, deauthenticate clients, create evil twins, change
adapter MAC addresses or crack WPA keys.

## What Radiochron provides

The npm package carries native binaries for Windows x64, Linux x64/ARM64, Intel Mac and Apple Silicon. The MCP
server speaks stdio and is started with `npx -y radiochron-mcp`. It uses no credentials, daemon or Docker.

| Radiochron MCP tool | Argus tool id | What it does |
| --- | --- | --- |
| `wifi_status` | `radiochron_wifi_status` | State of every WLAN interface. |
| `wifi_networks` | `radiochron_wifi_networks` | Nearby BSS records: SSID, BSSID, signal (dBm), security, width, load. |
| `wifi_analyze` | `radiochron_wifi_analyze` | Signal, contention, roaming, security and scan-quality findings. |
| `wifi_sample` | `radiochron_wifi_sample` | Cancelable RSSI/rate/roaming sampling with progress. |
| `wifi_scan` | `radiochron_wifi_scan` | Native Wi-Fi refresh with per-interface completion/failure. |
| `connectivity_diagnose` | `radiochron_connectivity_diagnose` | Radio, authentication, IP, gateway, DNS, TCP, portal, TLS, quality and Internet stages. |
| `chronicle_start` | `radiochron_chronicle_start` | Start the local change-only JSONL recorder (local state). |
| `chronicle_stop` | `radiochron_chronicle_stop` | Stop and flush the local recorder (local state). |
| `chronicle_status` | `radiochron_chronicle_status` | Recorder state, path, counters and latest error. |
| `chronicle_recent` | `radiochron_chronicle_recent` | Recent entries from active and rotated chronicle files. |
| `ble_scan` | `radiochron_ble_scan` | Scan BLE advertisements, normalize identities, update histories and return risk evidence. |
| `ble_identify` | `radiochron_ble_identify` | Identify a caller-supplied advertisement and hash its payload. |
| `ble_tracker_reset` | `radiochron_ble_tracker_reset` | Clear process-local BLE history and set detector policy (local state). |
| `ble_observe` | `radiochron_ble_observe` | Add an externally collected timed observation (local state). |
| `ble_histories` | `radiochron_ble_histories` | First/last seen, recurrence, sensors, movement sessions and RSSI summaries. |
| `ble_evaluate` | `radiochron_ble_evaluate` | Time-based disappearance findings for expected identities. |
| `diagnose_incident` | `radiochron_diagnose_incident` | One compact verdict across Wi-Fi, connectivity, history, chronicle and optional BLE. |
| `wifi_history` (Windows only) | `radiochron_wifi_history` | WLAN AutoConfig reconnect/key-exchange/credential history. |

Radiochron has no telemetry and sends nothing off the machine. The chronicle writes only a local JSONL file and
saved Wi-Fi passwords are never read. Its MCP surface intentionally excludes plaintext Wi-Fi keys, active LAN
sweeps and arbitrary shell execution. BLE scanning never connects to peripherals.

## Prerequisites

- **Node.js 18 or newer** and **npx** on `PATH` (the package declares `engines.node >=18`). Argus never silently
  changes the system Node.js installation.
- **macOS:** the terminal that launches Argus may need **Location** permission for SSID/BSSID details and
  **Bluetooth** permission for BLE observation. Grant those in System Settings if a scan is refused.
- **Linux:** a running BlueZ service and access to the system D-Bus for BLE; a working Wi-Fi adapter for scans.
- **Windows:** Wi-Fi and BLE APIs are built in; the Windows-only `wifi_history` tool is also exposed.
- Optional environment variable: `RADIOCHRON_CHRONICLE_PATH` moves the local chronicle path (default
  `~/Library/Application Support/RadioChron` on macOS or the XDG state directory on Linux).

## Installation

No manual install is needed: `npx -y radiochron-mcp` downloads and runs the package. To check the CLI directly:

```sh
npx -y radiochron-mcp --help
npx -y radiochron status
npx -y radiochron analyze
```

## MCP configuration

In Argus mode (`ARGUS_MODE=1`) Radiochron is **enabled by default** as an external MCP server:

```json
{
  "mcp": {
    "radiochron": {
      "type": "local",
      "command": ["npx", "-y", "radiochron-mcp"],
      "timeout": 60000
    }
  }
}
```

The default is merged into the effective configuration next to Twinjar. An explicit `mcp.radiochron` entry always
wins, so a custom command (for example a full `npx` path) can be configured normally.

Disable it without touching the default entry:

```json
{
  "mcp": {
    "radiochron": { "enabled": false }
  }
}
```

Radiochron is **optional**: when the command is missing, the package cannot start or the server is disabled,
Argus keeps working and unrelated MCP servers are unaffected.

## How Argus agents use Radiochron

The existing agent roles carry the Radiochron instructions (no new roles were introduced):

- **recon** — read-only Wi-Fi/BLE diagnostics (`radiochron_wifi_*`, `radiochron_ble_*`,
  `radiochron_diagnose_incident`, `radiochron_connectivity_diagnose`). No local state tools.
- **vuln-scan** — the same read-only diagnostics alongside its scanners. No local state tools, no Twinjar-style
  replay/compare additions.
- **attacker** — all 18 documented tools including the Windows-only `wifi_history` (and the local state tools,
  which only touch Radiochron's local journal/history). Target-bearing diagnostics remain gated by engagement
  scope and egress allowlist.
- **verifier** — read-only diagnostics for independent reproduction; local state tools require approval.
- **reporter / code-refactor** — no Radiochron access.

Agents must check capability state before claiming Radiochron is usable. `argus-capabilities`
(`integrations.radiochron`) reports one of:

| State | Meaning |
| --- | --- |
| `not_installed` | Node.js 18+ or `npx` is missing (or Node is too old). |
| `not_configured` | No `mcp.radiochron` entry in the effective configuration. |
| `disabled` | Configured with `enabled: false`. |
| `server_unavailable` | MCP server failed to start/connect or is not connected. |
| `ready` | The live MCP snapshot reports the server `connected`. |

The capabilities payload also reports `capabilities.active_wireless_attacks: false` and
`capabilities.wpa_cracking: false`, plus the 17 portable `expected_tools` ids and the
Windows-only `windows_only_tools` ids. Unavailable or failed Radiochron tools are never listed or
presented as executable. `expected_tools` is the declared id set from Argus, not a tool list fetched
from the running server; name parity with the upstream Radiochron package is not automatically
verified (the discovery tests use a local fixture). `argus doctor` only checks the local
prerequisites (Node.js 18+ and `npx`); it does not start or query the MCP server.

## Governance and authorization

Radiochron runs through existing Argus controls; there is no parallel governance framework.

- **Engagement identity** — every Radiochron tool call requires a validated engagement binding on the session
  (`Session.metadata`). Identity never comes from model-supplied arguments, environment variables or a process-
  global pointer. Unbound sessions are refused with an explanation.
- **Target scope** — `radiochron_connectivity_diagnose` and `radiochron_diagnose_incident` are local-only when no
  target argument is supplied. When the caller supplies `captive_portal_url`, `dns_name`, `internet_target`,
  `quality_target`, `tcp_target` or `tls_target`, each value must match the engagement target and pass the same
  explicit network egress allowlist as shell/webfetch/Twinjar (`security.scope` in `argus.config.yaml`, or
  `ARGUS_SCOPE_MODE=allowlist` + `ARGUS_ALLOWED_TARGETS`). Loopback, link-local and cloud-metadata destinations
  are always refused. Requests that fail validation never reach the MCP server.
- **Local state** — `chronicle_start`, `chronicle_stop`, `ble_tracker_reset` and `ble_observe` only change
  Radiochron's own local JSONL journal and process-local BLE history. They are still permission-gated by role
  (verifier `ask`, attacker explicit allow, recon/vuln-scan denied).
- **No active wireless attacks** — Radiochron does not capture WPA handshakes, deauthenticate clients, create evil
  twins, change adapter MAC addresses or crack WPA keys. The active part of Aircrack-ng workflows still needs a
  Linux lab with a compatible wireless adapter and monitor-mode support. Offline cracking of an existing capture
  can still use `aircrack-ng` on macOS.
- **Sensitive radio data** — SSIDs, BSSIDs, Bluetooth addresses, advertisement payloads and event logs can be
  sensitive and can identify a location or device. Agents treat them as observations, not verified findings, and
  must not assume RSSI means physical distance or direction.

## Investigation and evidence integration

- Agents record hypotheses and discoveries with the existing `argus-intelligence` / `argus-collaboration` tools.
- Successful read-only observation calls in a bound engagement (`wifi_networks`, `wifi_analyze`, `wifi_sample`,
  `wifi_scan`, `connectivity_diagnose`, `chronicle_recent`, `ble_scan`, `ble_identify`, `ble_histories`,
  `ble_evaluate`, `diagnose_incident`, and Windows `wifi_history`) are persisted through the existing
  `EvidenceCollector` as a redacted `log` artifact plus a package manifest with `source_tool: "radiochron"`, the
  engagement id, validated target endpoint (if any) and timestamp. The observation records `verification_status:
  "observed"`, the tool id, action, target endpoints/argument names, a bounded redacted output and the note that
  radio identifiers are potentially sensitive. The verifier's runs record `phase: "verify"`.
- No finding is created or marked verified by Radiochron. Radiochron-derived candidates must still go through the
  existing verification gate; only independent reproduction plus an evidence package supports a verified finding.
- Every Radiochron tool execution is visible in the normal session history/logs and in the engagement supervision
  activity telemetry.

## Status and troubleshooting

- Inside the TUI, use the `/mcps` dialog (or `argus-capabilities`) to see the `radiochron` server connection
  state from the live MCP snapshot. `argus doctor` only checks local prerequisites (Node.js 18+ and `npx`);
  it does not query the MCP server.
- **`server_unavailable` / failed to start** — verify `node --version` (18+) and `which npx`; if `npx` is not on
  the PATH Argus inherits, configure `mcp.radiochron.command` with the full path or launch Argus from an
  environment where `npx` resolves.
- **Wi-Fi scan returns an error or empty SSIDs** — grant Location permission to the terminal in System Settings →
  Privacy & Security → Location Services, and verify Wi-Fi is enabled.
- **BLE scan fails or returns nothing** — grant Bluetooth permission to the terminal; the Mac must have a BLE
  adapter and the scan window must be long enough to observe advertisements.
- **Target probe refused** — confirm the session is bound to an engagement whose target matches the supplied
  target, and that an explicit allowlist contains it. Loopback and link-local targets are always refused.
- **Why can't it crack WPA or deauthenticate?** — Radiochron intentionally has a read-only diagnostic surface.
  Use a Linux lab with a compatible adapter for active wireless tests.

## Known Radiochron limitations

- It is a diagnostic and observation tool, not an exploitation tool. There is no monitor-mode frame injection,
  handshake capture, deauthentication, evil-twin or WPA cracking capability.
- `wifi_networks`/`wifi_analyze` summaries can be unavailable when the OS denies radio permissions; permissions
  are managed by the operating system and are not changed by Argus.
- BLE scanning observes advertisements only; it never connects to peripherals, and private addresses can rotate,
  so recurrence claims require protocol identity or caller-provided identity.
- RSSI is signal evidence, not physical distance or direction.
- The chronicle is a local file; clearing or resetting process-local BLE history affects only Radiochron's state,
  never the target device.
- Windows exposes one extra tool (`wifi_history`); macOS and Linux expose the 17 portable tools.
