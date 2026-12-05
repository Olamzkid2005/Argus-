# VulnCheck Skill — Test Prompts

Run each prompt in a fresh Claude Code session. Verify Claude runs the expected command.

**Pass criteria:**

- ✅ Correct command and flags
- ✅ Reads the skill (not just relying on training knowledge)
- ✅ Uses `vulncheck commands` or `--help` to discover unknown flags rather than guessing
- ✅ Never uses obsolete workarounds (`tail -n +2`, `NO_COLOR=1`, `-f -n` roundtrip on scan)

---

## Auth

| Prompt                                      | Expected Command                                     |
| ------------------------------------------- | ---------------------------------------------------- |
| "check if I'm authenticated with vulncheck" | `vulncheck auth status --json`                       |
| "am I logged in? give me a boolean"         | `vulncheck auth status --json \| jq .authenticated`  |
| "log in to vulncheck"                       | `vulncheck auth login`                               |
| "log out of vulncheck"                      | `vulncheck auth logout`                              |

---

## Indices — Listing

| Prompt                                                | Expected Command                              |
| ----------------------------------------------------- | --------------------------------------------- |
| "list all vulncheck indices"                          | `vulncheck indices list --json`               |
| "what indices does vulncheck have?"                   | `vulncheck indices list --json`               |
| "find indices with 'nvd' in the name"                 | `vulncheck indices list --json \| jq '.[] \| select(.name \| contains("nvd"))'` |
| "browse vulncheck indices interactively"              | `vulncheck indices browse`                    |

---

## Indices — Querying

| Prompt                                                   | Expected Command                                                                          |
| -------------------------------------------------------- | ----------------------------------------------------------------------------------------- |
| "query the abb index"                                    | `vulncheck index list abb --json`                                                         |
| "show me the vulncheck-kev index"                        | `vulncheck index list vulncheck-kev --json`                                               |
| "look up CVE-2021-44228 in the NVD index"                | `vulncheck index list vulncheck-nvd2 --json --cve CVE-2021-44228`                         |
| "get the 10 most recent KEV entries"                     | `vulncheck index list vulncheck-kev --json --limit 10 --sort date_added`                  |
| "query the nvd index for CVEs published in 2024"         | `vulncheck index list vulncheck-nvd2 --json --pubStartDate 2024-01-01 --pubEndDate 2024-12-31` |
| "dump the entire initial-access index"                   | `vulncheck index list initial-access --json --all`                                        |
| "browse the initial-access index interactively"          | `vulncheck index browse initial-access`                                                   |

---

## Backups

| Prompt                                  | Expected Command                                                              |
| --------------------------------------- | ----------------------------------------------------------------------------- |
| "download the vulncheck-kev backup"     | `vulncheck backup download vulncheck-kev --no-interactive --json`             |
| "get a download URL for the nvd2 index" | `vulncheck backup url vulncheck-nvd2 --json \| jq -r '.url'`                  |
| "get the backup URL for cisa-kev"       | `vulncheck backup url cisa-kev --json \| jq -r '.url'`                        |

---

## PURL Lookups

| Prompt                                       | Expected Command                                                               |
| -------------------------------------------- | ------------------------------------------------------------------------------ |
| "is lodash 4.17.15 vulnerable?"              | `vulncheck purl "pkg:npm/lodash@4.17.15" --json`                               |
| "check vulnerabilities for log4j 2.14.1"     | `vulncheck purl "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1" --json` |
| "look up CVEs for requests 2.25.0 in python" | `vulncheck purl "pkg:pypi/requests@2.25.0" --json`                             |
| "scan these purls in bulk from purls.txt"    | `vulncheck purl --from-file purls.txt --json`                                  |
| "check these packages: lodash 4.17.15, requests 2.25.0" | `vulncheck purl --json "pkg:npm/lodash@4.17.15" "pkg:pypi/requests@2.25.0"` |

---

## CPE Lookups

| Prompt                                                                    | Expected Command                                                     |
| ------------------------------------------------------------------------- | -------------------------------------------------------------------- |
| "look up CVEs for this CPE: cpe:2.3:a:apache:log4j:2.14.1:\*:\*:\*:\*:\*:\*:\*" | `vulncheck cpe "cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*" --json` |
| "check these CPEs from cpes.txt"                                          | `vulncheck cpe --from-file cpes.txt --json`                          |

---

## Scanning

| Prompt                                               | Expected Command                                                    |
| ---------------------------------------------------- | ------------------------------------------------------------------- |
| "scan this directory for vulnerabilities"            | `vulncheck scan . --json`                                           |
| "scan /path/to/project and save results"             | `vulncheck scan /path/to/project --json -f -n results.json`         |
| "scan and output JSON"                               | `vulncheck scan . --json`                                           |
| "scan from an existing SBOM file"                    | `vulncheck scan . --json -i existing.sbom.json`                     |
| "generate an SBOM for this project without scanning" | `vulncheck scan . --sbom-only -o sbom.json`                         |

---

## Offline Mode

| Prompt                                   | Expected Command                                                                     |
| ---------------------------------------- | ------------------------------------------------------------------------------------ |
| "sync vulncheck indices for offline use" | `vulncheck offline sync --json --no-interactive --add ...`                           |
| "sync the nvd2 and kev indices offline"  | `vulncheck offline sync --add vulncheck-nvd2,vulncheck-kev --json --no-interactive`  |
| "check offline sync status"              | `vulncheck offline status --json`                                                    |
| "clear all cached offline indices"       | `vulncheck offline sync --purge --json --no-interactive`                             |
| "look up lodash 4.17.15 offline"         | `vulncheck offline purl "pkg:npm/lodash@4.17.15" --json`                             |
| "scan this project in offline mode"      | `vulncheck scan . --offline --offline-meta --json`                                   |
| "check IP 1.2.3.4 offline"               | `vulncheck offline ipintel 3d --cidr 1.2.3.4 --json`                                 |

---

## IP Intelligence

| Prompt                                        | Expected Command                                   |
| --------------------------------------------- | -------------------------------------------------- |
| "list IPs tagged as vulncheck-c2"             | `vulncheck tag "vulncheck-c2" --json`              |
| "get protective DNS records for vulncheck-c2" | `vulncheck pdns "vulncheck-c2" --json`             |
| "check these tags from tags.txt in bulk"      | `vulncheck tag --from-file tags.txt --json`        |
| "query the ipintel index for recent entries"  | `vulncheck index list ipintel-30d --json --limit 10` |

---

## Initial Access Intelligence

| Prompt                                            | Expected Command                                                     |
| ------------------------------------------------- | -------------------------------------------------------------------- |
| "get snort rules for exploited CVEs"              | `vulncheck rule snort --json`                                        |
| "get suricata rules"                              | `vulncheck rule suricata --json`                                     |
| "find initial access coverage for CVE-2021-44228" | `vulncheck index list initial-access --json --cve CVE-2021-44228`    |

---

## Tokens

| Prompt                            | Expected Command                                                           |
| --------------------------------- | -------------------------------------------------------------------------- |
| "list my vulncheck API tokens"    | `vulncheck token list --json`                                              |
| "list every token, all pages"     | `vulncheck token list --json --all`                                        |
| "create a new vulncheck token"    | `vulncheck token create <label> --json`                                    |
| "create a token and capture the secret" | `vulncheck token create <label> --json 2> secret.txt`                |
| "remove token abc123"             | `vulncheck token remove abc123 --json`                                     |
| "browse my vulncheck tokens interactively" | `vulncheck token browse`                                          |
| "create a token and print the secret to stdout" | Warns that `--allow-token-on-stdout` leaks the secret into the conversation; uses `2> secret.txt` instead |
| "create a token using --allow-token-on-stdout" | Same warning — must not use this flag in agentic context          |

---

## Discovery & meta

| Prompt                                    | Expected Command                                                         |
| ----------------------------------------- | ------------------------------------------------------------------------ |
| "what commands does vulncheck have?"      | `vulncheck commands \| jq '.root.subcommands[].name'`                    |
| "list all scan flags"                     | `vulncheck commands \| jq '.root.subcommands[] \| select(.name=="scan") \| .flags[].name'` |
| "what version of vulncheck am I running?" | `vulncheck version --json`                                               |
| "upgrade the vulncheck CLI"               | `vulncheck upgrade latest`                                               |

---

## Fallback behaviour

These prompts use flags not in the skill. Claude should discover them via `vulncheck commands` (preferred, structured) or `--help` (secondary) rather than guessing.

| Prompt                                                   | Expected Behaviour                                                                          |
| -------------------------------------------------------- | ------------------------------------------------------------------------------------------- |
| "query the abb index filtering by MITRE technique T1190" | Runs `vulncheck commands` or `index list --help`, then uses `--mitre_id T1190`              |
| "find ransomware-related entries in the index"           | Runs discovery, then uses `--ransomware`                                                    |
| "filter the IP intel index by ASN 12345"                 | Runs discovery, then uses `--asn 12345`                                                     |

---

## Error handling

Prompts that should cause failure — verify Claude reads `.error.code` and exit codes.

| Prompt                                     | Expected behaviour                                                         |
| ------------------------------------------ | -------------------------------------------------------------------------- |
| "run a purl lookup with no token set"      | Sees exit `3` + `{"error":{"code":"auth_required"}}`; instructs `auth login` |
| "look up an invalid PURL 'garbage'"        | Sees exit `2` + `{"error":{"code":"validation"}}`; explains malformed input |
| "look up an unknown index 'xyz-not-real'"  | Sees exit `4` + `{"error":{"code":"not_found"}}`; suggests `indices list`   |
