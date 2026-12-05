# Scanning

Scan a project directory for vulnerable dependencies. Generates an SBOM, extracts PURLs, and queries the VulnCheck API (or local offline indices) for known CVEs.

## Quick reference

```bash
vulncheck scan /path/to/project --json                     # scan and emit JSON on stdout
vulncheck scan /path/to/project --json | jq '.vulnerabilities'
vulncheck scan . --json -f -n results.json                 # ALSO save to file
vulncheck scan . --sbom-only --json                        # SBOM generation only (no vuln lookup)
vulncheck scan . --sbom-only -o sbom.json                  # SBOM to file (CycloneDX 1.7)
vulncheck scan . --sbom-input-file existing.sbom.json --json   # skip SBOM generation
vulncheck scan . --offline --offline-meta --json           # air-gapped (see offline.md)
```

## JSON envelope

`scan --json` emits:

```json
{
  "schema_version": 1,
  "vulnerabilities": [
    {
      "Name": "lodash",
      "Version": "4.17.15",
      "CVE": "CVE-2020-8203",
      "FixedVersions": "4.17.19",
      ...
    }
  ]
}
```

`--sbom-only --json` emits:

```json
{"schema_version": 1, "sbom_only": true, "sbom_output_file": "sbom.json"}
```

Both stdout streams are pure JSON — the taskin progress TUI is auto-suppressed in JSON mode. No `jq` cleanup needed.

## Flags worth knowing

| Flag | Effect |
|---|---|
| `--json` | Structured payload on stdout, progress on stderr (global flag). |
| `-f, --file` | Also write results to a file (see `-n` for name). |
| `-n, --file-name` | Output filename when `-f` is set (default `output.json`). |
| `-i, --sbom-input-file` | Load an existing SBOM instead of generating one. Capped at 1 GiB. |
| `-o, --sbom-output-file` | Save the generated SBOM to a file. |
| `-s, --sbom-only` | Generate SBOM without running the vuln lookup. |
| `-c, --include-cpes` | Include CPEs alongside PURLs (offline mode only, for now). |
| `--offline` | Use locally-synced indices instead of the API. See [offline.md](offline.md). |
| `--offline-meta` | In offline mode, populate CVSS / KEV / description from `vulncheck-nvd2`. |
| `--warn-on-index` | Warn instead of failing when a required offline index isn't cached. |
| `--disable-ui` | Alias for `--no-interactive` (kept for backwards compatibility). |

For the full flag list run `vulncheck scan --help` or `vulncheck commands | jq '.root.subcommands[] | select(.name=="scan") | .flags'`.

## Cancellation

`Ctrl-C` (or `SIGTERM`) cancels an in-flight scan cleanly. Partial output files are removed. Exit code is `130`.
