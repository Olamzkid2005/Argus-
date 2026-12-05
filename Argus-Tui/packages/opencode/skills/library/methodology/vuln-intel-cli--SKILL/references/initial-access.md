# Initial Access Intelligence

Detection rules, exploit coverage, and artifacts for CVEs with active exploitation.

## Detection Rules

Get Snort or Suricata rules for exploited CVEs:

```bash
# Default — always use --json in agentic context
vulncheck rule snort --json          # array of rule lines
vulncheck rule suricata --json

# Human-readable (only if explicitly requested)
vulncheck rule snort                 # plain text
vulncheck rule suricata --table      # tabular
```

**Example Snort output (text mode):**
```
alert tcp any any -> any any (
  msg:"VULNCHECK CVE-2021-36260 Hikvision IP Camera Exploit Attempt";
  flow:to_server;
  content:"PUT"; http_method;
  content:"/SDK/webLanguage"; http_uri;
  classtype:web-application-attack;
  reference:cve,CVE-2021-36260;
  sid:12700001; rev:2;
)
```

## Batch rule lookup

`rule` accepts multiple names via stdin or `--from-file`:

```bash
echo -e "snort\nsuricata" | vulncheck rule --json
```

## Querying the Initial Access Index

The `initial-access` index contains exploit code, PoCs, detection artifacts, and metadata for CVEs with known exploitation:

```bash
vulncheck index list initial-access --json --limit 10
vulncheck index list initial-access --json --cve CVE-2021-44228
vulncheck index list initial-access --json --pubStartDate 2024-01-01 --order desc
vulncheck index list initial-access --json --all | jq '. | length'   # full index
```

For the full filter flag reference:

```bash
vulncheck index list --help
# or:
vulncheck commands | jq '.root.subcommands[] | select(.name=="index") | .subcommands[] | select(.name=="list") | .flags[].name'
```
