# Offline Mode

Sync indices locally for air-gapped environments or faster repeated lookups.

## Sync & Status

```bash
vulncheck offline sync --add vulncheck-nvd2,vulncheck-kev --json --no-interactive
vulncheck offline sync --purge --json --no-interactive
vulncheck offline status --json                           # array of cached indices
```

`offline sync` picks up `--json`/`--no-interactive` cleanly now. The taskin progress UI is bypassed under `--json` — output is a stable summary envelope:

```json
{"schema_version": 1, "action": "sync", "selected": ["vulncheck-nvd2","vulncheck-kev"], "elapsed_seconds": 47.3}
```

Under `--no-interactive` without `--add` / `--remove` / `--purge`, sync refuses (exit 2, code `validation`) rather than launching the multi-select picker.

## Offline Lookups

```bash
vulncheck offline purl "pkg:npm/lodash@4.17.15" --json
vulncheck offline cpe "cpe:2.3:a:vendor:product:version:*:*:*:*:*:*:*" --json
vulncheck offline ipintel 3d --cidr 1.2.3.4 --json     # 3-day window
vulncheck offline ipintel 10d --cidr 1.2.3.4 --json    # 10-day window
vulncheck offline ipintel 30d --cidr 1.2.3.4 --json    # 30-day window
```

If the required index isn't cached the command exits with a validation error naming the exact `vulncheck offline sync --add <name>` command to run first.

## Offline Scanning

```bash
vulncheck scan /path/to/project --offline --json
vulncheck scan /path/to/project --offline --offline-meta --json   # + populate CVSS/KEV metadata
vulncheck scan /path/to/project --offline --warn-on-index --json  # warn instead of fail on missing indices
```

`--offline-meta` requires the `vulncheck-nvd2` index to be cached. Run `vulncheck offline sync --add vulncheck-nvd2` first, or accept the CVE list without CVSS scores.
