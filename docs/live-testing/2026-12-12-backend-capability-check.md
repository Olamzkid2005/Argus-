# 2026-12-12 — Backend capability check

## Scope

Check that the Argus backend works in this environment: runtime, MCP tools, workflows, engagement store, attack graph, persistence and encryption.

No provider calls were made. No configuration was changed.

## Results

| Area | Command or test | Result |
| --- | --- | --- |
| Runtime health | `argus doctor` | 12 passed, 3 warnings, 0 failed |
| Core engine | `python scripts/smoke_test.py` | 169 passed, 0 failed, 0 skipped |
| Attack graph logic | `pytest tests/test_attack_graph.py tests/test_attack_graph_db.py` | 55 passed |
| Graph, chain and related units | `pytest tests/ -k "attack_graph or graph or chain"` | 257 passed, 111 skipped, 3 warnings |
| MCP tools | `argus tools` | 93 registered tools |
| Workflows | `argus workflows` | 8 definitions |
| Engagement store (read) | `argus engagements --json` | works, 361 records in `~/.argus/argus.db` |
| Encryption | `argus encryption status` | was NOT initialized; key created later (see update) |
| PostgreSQL | env, port 5432, psql | not available |
| Redis | `REDIS_URL` | not set |
| Zword (optional) | doctor probe | failed (exit 1) |

## Failures and gaps

### 1. Encrypted engagements cannot be opened

`argus doctor` warns:

```text
storage.encryption.enabled is true but no master key could be loaded
(keychain service "argus", account "master-key")
Encryption at rest is OFF for this run; engagement databases will be written in plaintext.
```

`argus findings ENG-mxcewl4v-2d` fails:

```text
Error: Cannot open encrypted engagement ENG-mxcewl4v-2d: master key not loaded.
```

`argus encryption status` says: `✗ Encryption is NOT initialized. No master key found.`

Impact:

- Encrypted engagements from earlier sessions cannot be read.
- The attack map and findings views for those engagements are blocked.
- New runs write plaintext while the warning is active.

Cause: the config enables encryption, but the master key is absent. The keychain entry may be missing, or the keychain may be locked. `~/.argus/settings-encryption.key` exists, but it is not read here.

### 2. No PostgreSQL

- `DATABASE_URL` is unset.
- Nothing listens on port 5432.
- `psql`, `pg_isready` and Docker are not installed.

Impact:

- 111 graph and database tests skip with `DATABASE_URL not reachable`.
- The `attack_paths` and graph tables (migrations 029 and 033) are not created in the local SQLite store. `~/.argus/argus.db` has 9 tables, none for graph paths.
- Attack graph logic and local-mode persistence tests pass, but cross-run graph storage is inactive.

### 3. No Redis

- `REDIS_URL` is unset, so the Celery path is unavailable. The CLI assessment path does not need it.
- One Redis-dependent test skips.

### 4. Minor

- `argus status` is not a CLI command. It is a TUI slash command only.
- The optional Zword tool probe fails. Reversing continues with the other tools.
- The credential file `~/.argus/credentials.json` is stored in plaintext while encryption is enabled.

## Attack graph status

- `AttackGraph` builds findings into nodes, edges, chains and risk-ranked paths. Its tests pass.
- `AttackGraphRepository` saves and loads paths in the database layer. Its tests pass in local mode.
- Live graph data for the newest engagements cannot be shown because those engagements cannot be opened (see failure 1).
- The `attack-graph` tool is registered as a candidate. `attack_path_generator` and `attack_surface_mapper` are confirmed.

## Update — master key initialized (2026-12-12)

Ran `argus encryption init` after explicit approval.

```text
✓ Master key generated and stored in macOS Keychain.
Master key: PRESENT (fingerprint: 5183f7e5...)
Key length: 256 bits (AES-256-GCM)
```

Effect:

- New assessments will encrypt engagement data with this key.
- Old encrypted engagement `ENG-mxcewl4v-2d` still cannot be read. The error changed to a decryption failure:

  ```text
  Error: Failed to decrypt engagement database: Unsupported state or unable to authenticate data
  ```

  This confirms the old data used a different key that is not in the keychain. Keep any backup of the old key.
- Doctor now logs: `Failed to decrypt credentials file ... Falling back to plaintext.` The file is plain JSON and the fallback loads both roles `admin` and `editor`. This warning is noise, not a new failure.
- Export a backup: `argus encryption export --passphrase <your-passphrase>`. Do not store the passphrase in the repo.

## Suggested next actions

1. Keep the old master key backup if one exists. The new key does not decrypt old engagements.
2. Start a local PostgreSQL and set `DATABASE_URL` to enable the graph tables and the skipped tests.
3. Set `REDIS_URL` only if the Celery path is needed.
4. Re-run this check after the database decision.

## Commands used

```bash
argus doctor
argus tools
argus workflows
argus engagements --json
argus findings ENG-mxcewl4v-2d
argus encryption status
python scripts/smoke_test.py
pytest tests/test_attack_graph.py tests/test_attack_graph_db.py -q
pytest tests/ -q -k "attack_graph or graph or chain"
```
