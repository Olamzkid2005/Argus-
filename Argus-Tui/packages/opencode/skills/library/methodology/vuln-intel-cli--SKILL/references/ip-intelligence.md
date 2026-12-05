# IP Intelligence

Query C2 infrastructure, botnets, honeypots, and potentially vulnerable systems.

## Tag / PDNS lookups

```bash
vulncheck tag "vulncheck-c2" --json           # IPs for a tag
vulncheck pdns "vulncheck-c2" --json          # protective DNS records for a tag
```

## Batch input

Both `tag` and `pdns` accept multiple names via stdin or `--from-file`. Batch requires `--json`.

```bash
cat tags.txt | vulncheck tag --json
vulncheck tag --from-file tags.txt --json

cat lists.txt | vulncheck pdns --json
vulncheck pdns --from-file lists.txt --json
```

Batch response is the stable `[{input, data, error}, …]` envelope in input order.

## Rich filtering — query the index directly

For CIDR, ASN, country, hostname, and other filters, query the `ipintel-*` indices:

```bash
vulncheck index list ipintel-30d --json --limit 10
vulncheck index list ipintel-30d --json --country US --limit 100
vulncheck index list ipintel-30d --json --asn 12345
vulncheck index list ipintel-30d --json --cidr 192.0.2.0/24
```

For the full filter set:

```bash
vulncheck index list --help
# or:
vulncheck commands | jq '.root.subcommands[] | select(.name=="index") | .subcommands[] | select(.name=="list") | .flags[].name'
```

Available timeframes: `ipintel-3d`, `ipintel-10d`, `ipintel-30d`, `ipintel-90d`.

For offline IP lookups see [offline.md](offline.md).
