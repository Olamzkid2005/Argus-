# mcpAD and Pentester MCP integrations

Argus integrates two more optional external MCP servers through the existing MCP client,
agent roles, engagement binding, scope checks and evidence pipeline:

- **mcpAD** — read-only Active Directory / LDAP inventory and security audit;
- **Pentester MCP** — 312 tool wrappers across 217 penetration-testing toolkits.

Both are **enabled by default in Argus mode** (`ARGUS_MODE=1`), next to Twinjar and
Radiochron. An explicit config entry always wins. Disable one with `enabled: false`:

```json
{
  "mcp": {
    "mcpad": { "enabled": false },
    "pentester": { "enabled": false }
  }
}
```

Missing prerequisites or a failed server are reported as warnings and never block unrelated
MCP servers or Argus tools. `argus-capabilities` (`integrations.mcpad`,
`integrations.pentester`) reports one of `not_configured`, `disabled`, `not_installed`,
`server_unavailable` or `ready`, plus the declared tool ids and the connection state from the
live MCP snapshot. `argus doctor` adds an optional local-prerequisite check for each
integration (`uv`/`uvx`, AD settings for mcpAD, the bundled Pentester config); it does not
start or query the MCP servers or read their tool lists.

---

## mcpAD (Active Directory / LDAP)

mcpAD ([github.com/matteoredaelli/mcpAD](https://github.com/matteoredaelli/mcpAD)) is a local
stdio MCP server built on the `msad` library. At version `0.10.0` it registers **81 read-only
tools** and **3 optional write tools**. Argus runs the pinned PyPI package with `uvx`:

```json
{
  "mcp": {
    "mcpad": {
      "type": "local",
      "command": ["uvx", "--from", "mcpad==0.10.0", "mcpad"],
      "timeout": 300000
    }
  }
}
```

### Read-only by default

The default server is read-only because Argus never sets `MCPAD_ALLOW_WRITE`. The three write
tools (`mcpad_add_group_member`, `mcpad_remove_group_member`, `mcpad_unlock_account`) exist
only when the operator starts the server with `MCPAD_ALLOW_WRITE=1`. Argus does not set or
change that variable and does not supply AD credentials. Connection settings come from the
server's own `~/.msad.toml` (`msad init`) or `MSAD_*` environment variables.

### Permissions and governance

| Role | Read-only `mcpad_*` | Optional write tools |
| --- | --- | --- |
| recon | allow | deny |
| vuln-scan | allow | deny |
| attacker | allow | ask |
| verifier | allow | ask |
| reporter / code-refactor | deny | deny |

Every mcpAD call requires a validated engagement binding on the session. All successful read
and write calls are persisted as observed evidence (`source_tool: mcpad`,
`verification_status: observed`); the four connection diagnostics (`health`,
`test_connection`, `whoami`, `get_rootdse_info`) return results without creating an evidence
package. Directory objects, attributes, descriptions and group memberships are sensitive
data and are treated as observations, not verified findings.

### Prerequisites

- `uv` and `uvx` on `PATH`; `uvx` manages Python 3.11+.
- AD connection settings (`~/.msad.toml` or `MSAD_*`) for queries. The server can start
  without them, but audit calls fail until a bind is configured.
- **Intel macOS note:** `msad==0.19.0` pins `cryptography==50.0.1`, which has no x86_64 macOS
  wheel. `uv` builds it from source on Intel Macs; install Rust (`cargo` on `PATH`) and the
  Xcode Command Line Tools, and allow extra time for the first launch. ARM64 macOS and Linux
  use prebuilt wheels.

---

## Pentester MCP (217 toolkits, 312 tools)

Pentester MCP ([github.com/halilkirazkaya/pentester-mcp](https://github.com/halilkirazkaya/pentester-mcp))
is a local stdio MCP server that exposes generated wrappers for 217 security toolkits such as
nmap, ffuf, sqlmap, nuclei, Impacket, John the Ripper, hashcat and Metasploit. Argus runs it
from the pinned upstream commit `f0b678efadadcf0c2e0f3267601b94f80b5001b8` with a bundled full
config that enables all 217 wrappers (312 MCP tool functions):

```json
{
  "mcp": {
    "pentester": {
      "type": "local",
      "command": [
        "uvx", "--from",
        "https://github.com/halilkirazkaya/pentester-mcp/archive/f0b678efadadcf0c2e0f3267601b94f80b5001b8.tar.gz",
        "pentester-mcp",
        "/absolute/path/to/Argus-Tui/packages/opencode/src/argus/integrations/pentester-mcp-full.yaml"
      ],
      "timeout": 300000
    }
  }
}
```

Argus installs the pinned commit from the GitHub archive, not `git+https://`: a git checkout
makes `uv` clone the repo's `src/exegol-images` submodule (a large repository the Python
server does not use), which can make a first start hang for many minutes.

The bundled config path is resolved automatically; Argus passes an absolute path because the
upstream default config path is relative. Two optional environment variables help with local
development:

- `ARGUS_PENTESTER_MCP_DIR` — path to a synced local checkout; Argus runs
  `uv run --no-sync --directory <dir> pentester-mcp <config>`.
- `ARGUS_PENTESTER_MCP_CONFIG` — alternative YAML tool profile.

### Host tool binaries and Docker

The Python server is installed by `uvx`. The underlying security tools are **not** bundled:
`nmap`, `ffuf`, `sqlmap`, `john`, `hashcat`, Impacket scripts and the rest must be installed
on the host and on `PATH`. A missing binary fails only that wrapper call; the server stays up.
Upstream also documents an optional Docker sandbox. Argus defaults to local execution so no
Docker daemon or large image is required; an operator can override
`mcp.pentester.command` with the Docker `exec` form if they prefer isolation.

### Permissions and governance

`pentester_*` is allowed only for the **attacker** and **vuln-scan** roles. recon, verifier,
reporter and code-refactor are denied.

Every call requires a validated engagement binding. Argus scope-checks recognised target
arguments (host, URL, IP, CIDR, domain, DC/DNS/server fields, target lists and similar)
against the engagement target and the explicit egress allowlist. Safety rules:

- Target-list **file** arguments (`targets_file`, `target_file`, `target_list_file`,
  `list_file`, `list_files`, `url_list_file`, `url_file_path`, `url_list_path`, `urls_file`,
  `host_file`, `subdomain_file`, `subdomains_file`, `domains_file`, `endpoints_file`, …) are
  refused because Argus cannot inspect their contents.
- Wildcards, CIDR ranges and IP ranges are refused in target arguments; pass explicit
  in-scope hosts.
- AD realm names (`domain`, `domain_name`, `domains`, `target_domain`) are treated as realm
  metadata and skipped only when a separate AD destination (`dc_ip`, `dc_host`, `dc_hostname`,
  `dc`, `domain_controller`, `target_dc_ip`, `kdc_host`) is present; that destination is
  still checked.
- Scope checking is argument-based. Wordlists, config files and tool-specific flags are
  indirect inputs and must stay inside the authorised engagement; refuse a request rather
  than passing an out-of-scope list.
- Listeners and background sessions started with `start_*` tools must be stopped with their
  matching `stop_*` tools.

Successful calls are persisted as observed evidence (`source_tool: pentester`,
`verification_status: observed`). Wrapper output can contain credentials, hashes or cracked
passwords; persisted output and argument summaries are redacted and nested argument payloads
are not copied into evidence. Treat all wrapper output as sensitive observations, not verified
findings.

### Prerequisites and first run

- `uv`/`uvx` on `PATH`; `uvx` fetches the pinned git package on first launch, which can take
  several minutes and needs network access.
- Host toolkit binaries installed separately (or use the Docker override).
- **Intel macOS note:** some transitive Python dependencies (`cryptography`, `caio`) may build
  from source. Install Rust (`cargo` on `PATH`) and Xcode Command Line Tools and allow extra
  time for the first launch.

---

## Verification notes and limits

The tool counts and names in this document are declared values for the pinned upstream
versions; they are not automatically verified against the real servers:

- `argus doctor` only probes local prerequisites — `uv`/`uvx` on `PATH`, the AD connection
  settings (`~/.msad.toml` or `MSAD_*`) for mcpAD, and the bundled Pentester config file. It
  does not start or query either MCP server and does not fetch their tool lists.
- `argus-capabilities` (`integrations.mcpad`, `integrations.pentester`) reports the declared
  `expected_tools` ids (`optional_write_tools` for mcpAD) and the connection state from the
  live MCP snapshot (for example `connected` or `failed`). It does not call the server to
  refresh its tool list.
- Name parity with the upstream servers is not automatically verified. The MCP discovery
  tests use local fixtures rather than the real mcpAD or Pentester servers. Check the live
  tool list of the installed upstream version before relying on exact names or counts.

Argus does not claim these servers are installed or connected when they are not.
