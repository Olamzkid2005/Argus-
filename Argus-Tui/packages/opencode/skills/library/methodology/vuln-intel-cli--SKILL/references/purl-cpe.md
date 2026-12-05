# PURL and CPE Lookups

Look up vulnerabilities for a specific package version or CPE. Both commands support single-value invocation and batch input.

## Single PURL Lookup

```bash
vulncheck purl "<purl>" --json
```

**Examples by ecosystem:**
```bash
vulncheck purl "pkg:npm/lodash@4.17.15" --json
vulncheck purl "pkg:pypi/requests@2.25.0" --json
vulncheck purl "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1" --json
vulncheck purl "pkg:golang/github.com/golang-jwt/jwt@3.2.1" --json
vulncheck purl "pkg:cargo/serde@1.0.0" --json
vulncheck purl "pkg:nuget/newtonsoft.json@12.0.3" --json
```

Supported ecosystems: npm, pypi, maven, cargo, gem, golang, nuget, hackage, hex, pub, and more.

The PURL result is the complete answer — do not follow up with index lookups unless the user explicitly asks for more detail.

## Batch PURL Lookup

`purl` accepts many PURLs via stdin or `--from-file`. Batch mode uses the server-side `/v3/purls` batch endpoint (one HTTP call, not N). Batch requires `--json`.

```bash
# From stdin
cat purls.txt | vulncheck purl --json

# From file (blank lines and #-prefixed comments are ignored)
vulncheck purl --from-file dependencies.txt --json

# From multiple positional args
vulncheck purl --json \
  "pkg:npm/lodash@4.17.15" \
  "pkg:pypi/requests@2.25.0" \
  "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"
```

**Batch response envelope** (stable — one row per input, in input order):

```json
[
  {"input": "pkg:npm/lodash@4.17.15", "data": {...}},
  {"input": "pkg:bad/unknown", "error": "no result returned for this purl"}
]
```

## Single CPE Lookup

```bash
vulncheck cpe "<cpe-string>" --json
```

**Example:**
```bash
vulncheck cpe "cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*" --json
```

**Example output:**
```json
[
  "CVE-2021-44228",
  "CVE-2021-44832",
  "CVE-2021-45046",
  "CVE-2021-45105"
]
```

CPE format: `cpe:2.3:<part>:<vendor>:<product>:<version>:*:*:*:*:*:*:*`
- `part`: `a` (application), `o` (OS), `h` (hardware)

## Batch CPE Lookup

Same shape as batch PURL. `cpe` has no server-side batch endpoint, so the CLI loops client-side on a shared HTTP connection.

```bash
cat cpes.txt | vulncheck cpe --json
vulncheck cpe --from-file cpes.txt --json
```
