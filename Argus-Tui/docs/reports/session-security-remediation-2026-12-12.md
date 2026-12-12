# Session secret-leakage remediation (2026-12-12)

Status: implemented on an isolated branch, tested, not merged.
Scope: OpenCode session persistence and sensitive-data handling in Argus.
Out of scope: engagement creation, run-context, `delegate_shim`, SPEC, verification
contracts, engagement policy enforcement, evidence persistence architecture, Phase 11
operational reliability.

## 1. Root causes

1. **Session persistence copied model/tool payloads verbatim.** The V1 session projector
   (`packages/core/src/session/projector.ts`) is the single writer of the `session`,
   `message` and `part` rows. It serialized `MessageUpdated` / `PartUpdated` event data as
   JSON with no sanitization. Tool arguments (`state.input`), tool results
   (`state.output`), titles, errors and metadata therefore retained bearer tokens, JWTs,
   API keys, passwords, cookies and connection strings.
2. **Redaction existed only at the reporting/export boundary.** `argus/shared/redaction.ts`
   was applied by report generation, the finding analyzer and `opencode export`. The
   underlying session rows (and therefore the TUI, share links, `session import`,
   diagnostics and backups) were never sanitized. Redacting the report does not protect the
   database.
3. **Tool-output overflow files were plaintext.** `Truncate.write` persisted the full output
   of any tool that exceeded the line/byte limit to `<data>/tool-output/tool_*` for seven
   days. Shell, MCP and WebFetch output overflowed into those files unmodified.
4. **Diagnostic logs were plaintext.** `@opencode-ai/core/util/log` assembled and wrote log
   lines (including serialized `extra` objects, error causes and stack traces) without
   redaction.
5. **Secondary persistence surfaces were unguarded.** The JSON storage tree
   (`<data>/storage/**`, including `session_diff` patches) and `session import` wrote
   unredacted content.
6. **The V2 session-message table had the same gap.** `session_message` rows were written
   from the encoded event payload without sanitization.

## 2. Sensitive persistence surfaces identified

| Surface | Written by | Data at risk | Now sanitized |
| --- | --- | --- | --- |
| `session` table (`title`, `metadata`, `summary_diffs`) | `SessionProjector.sessionRow` | Credentials quoted in generated titles/summaries, diff patches | Yes |
| `message` table (`data`) | `SessionProjector.messageData` | User/assistant text, errors (`responseBody`, `requestBodyValues`), metadata | Yes |
| `part` table (`data`) | `SessionProjector.partData` | Tool args, tool output, bash output, MCP results, subagent prompts, WebFetch bodies, file snippets | Yes |
| `session_message` table (`data`, V2) | `SessionProjector` adapters via `encodeMessage` | Same payloads through the V2 projection | Yes |
| `<data>/tool-output/tool_*` | `Truncate.write` | Full overflow output of shell/MCP/WebFetch | Yes |
| `<data>/log/*.log`, `dev.log` | `Log.build` | Arguments, URLs, headers, stack traces | Yes |
| `<data>/storage/**/*.json` | `Storage.write`/`update` | `session_diff` patches, snapshots, metadata | Yes |
| `session import` inserts | `cli/cmd/import.ts` | Bundles produced by older builds | Yes |
| Argus encrypted evidence DB | `argus/storage/encrypted-db.ts` | Raw evidence by design | Unchanged (protected boundary, see §8) |
| OS keychain master key | `argus/storage/encryption.ts` | Encryption key | Unchanged |
| TUI scrollback / clipboard / process memory | runtime | Live values needed for execution | Unchanged (cannot be removed while the tool runs) |

## 3. Files modified

New:

- `packages/core/src/util/redaction.ts` — shared rule set, `redactText`, `detectSecrets`,
  `redactValue`, `isSensitiveKey`.
- `packages/core/test/util/redaction.test.ts` — 15 primitive/structured tests.
- `packages/opencode/test/session/secret-persistence.test.ts` — 9 persistence tests that
  inspect the stored bytes.
- `packages/opencode/script/session-secret-audit.ts` — read-only operator audit.
- `docs/reports/session-security-remediation-2026-12-12.md` — this report.

Changed:

- `packages/core/src/session/projector.ts` — sanitizes session rows, message rows, part rows
  and V2 session-message rows before insert/upsert.
- `packages/core/src/util/log.ts` — redacts the assembled diagnostic line.
- `packages/opencode/src/argus/shared/redaction.ts` — delegates to the shared core rules so
  reporting and persistence cannot drift.
- `packages/opencode/src/tool/truncate.ts` — redacts the persisted overflow file.
- `packages/opencode/src/storage/storage.ts` — redacts every JSON document written to the
  storage tree.
- `packages/opencode/src/cli/cmd/import.ts` — sanitizes imported titles, metadata, messages
  and parts.

Not touched: engagement creation, run-context, `delegate_shim`, SPEC, verification
contracts, policy enforcement, encrypted evidence storage or its verification requirements.

## 4. Redaction architecture

```
tool/LLM runtime ──(original values)──► execution, TUI, plugins, model replay
        │
        ├── EventV2 (PartUpdated / MessageUpdated)
        │        └── SessionProjector ──redactValue()──► session / message / part /
        │                                               session_message rows
        ├── Truncate.write ──redactText()──► <data>/tool-output/*
        ├── Storage.write/update ──redactValue()──► <data>/storage/**/*.json
        ├── Log.build ──redactText()──► <data>/log/*.log
        └── opencode import ──redactValue()──► session rows
```

Design rules:

1. **Redact at the write, never at the read.** Readers (TUI, API, share, export) now see
   sanitized data because the stored bytes are sanitized. Export keeps its own redaction as
   defence in depth.
2. **Copies, not mutations.** `redactValue` is copy-on-write. The projector receives an
   event payload (already `structuredClone`d by `Session.updatePart`) and sanitizes a new
   object, so the running turn keeps the original arguments. Tests assert the published
   payload still contains the real values.
3. **Recursive with key and pattern rules.** Structured payloads are walked to depth 64.
   Credential-shaped **keys** (`authorization`, `password`, `apiKey`, `x-api-key`,
   `client_secret`, `private_key`, `cookie`, `credentials`, `aws_secret_access_key`,
   `database_url`, …) mask their scalar value while preserving the key name. Every **string**
   is additionally passed through pattern rules, so a token inside a bash command, URL,
   header dump, MCP payload or error message is caught even when the field name is generic.
4. **Stable, idempotent markers.** `__REDACTED__`, `__REDACTED_API_KEY__`,
   `__REDACTED_JWT__`, `__REDACTED_AWS_KEY__`, `__REDACTED_GITHUB_TOKEN__`,
   `__REDACTED_PRIVATE_KEY__`, `__REDACTED_CREDS__`. Re-redacting is a no-op, so data that
   crosses two boundaries cannot leak or degrade.
5. **Cycles and errors are safe.** Circular references, `Error` objects (message, stack,
   cause, own enumerable fields) and `toJSON()` payloads are sanitized instead of bypassing
   redaction through `JSON.stringify(exception)`.
6. **Forensic structure survives.** Only secret *values* are replaced. Finding IDs, tool
   names, call IDs, parameter names, headers, endpoints, paths, HTTP status codes,
   timestamps, counts and verification outcomes are untouched (tests assert this).

Categories covered: authorization/bearer/basic/other auth schemes, JWT, API keys
(OpenAI `sk-`, Anthropic `sk-ant-`, Google `AIza`, Stripe, SendGrid, GitHub, GitLab, npm,
Slack, Google OAuth), AWS access key IDs and secret access key assignments, passwords and
passphrases, session cookies and `Set-Cookie`, private key blocks (RSA/EC/OPENSSH/PGP/DSA),
database and service connection strings (PostgreSQL, MySQL, MariaDB, MongoDB, Redis, AMQP,
SMTP, FTP, LDAP, MSSQL, Oracle, ClickHouse, CouchDB, JDBC), HTTP/SMTP URL userinfo, SMTP
credentials, sensitive authentication headers (`X-API-Key`, `X-Auth-Token`, `X-Amz-Security-Token`,
`X-CSRF-Token`, …) and credentials in URL query parameters.

## 5. Before/after examples (synthetic values only)

Tool part row (`part.data`), before:

```json
{
  "type": "tool",
  "tool": "bash",
  "callID": "call_secret_persistence",
  "state": {
    "status": "completed",
    "input": {
      "command": "curl -s -H \"Authorization: Bearer synthetic-bearer-0123456789\" \"https://api.example.test/v1/users/42?token=synthetic-subagent-token&page=2\"",
      "apiKey": "sk-synthetic012345678901234567890",
      "password": "synthetic-password-value"
    },
    "output": "HTTP/1.1 200 OK\nAuthorization: Bearer synthetic-bearer-0123456789\nCookie: session=synthetic-cookie-value\n{\"jwt\":\"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJzeW50aGV0aWMifQ.c3ludGhldGljLXNpZw\",\"id\":42}\npostgres://dbuser:synthetic-db-password@db.example.test:5432/app",
    "metadata": { "exit": 0, "endpoint": "/v1/users/42", "status": 200, "aws": "AKIAIOSFODNN7EXAMPLE" }
  }
}
```

After (persisted copy):

```json
{
  "type": "tool",
  "tool": "bash",
  "callID": "call_secret_persistence",
  "state": {
    "status": "completed",
    "input": {
      "command": "curl -s -H \"Authorization: Bearer __REDACTED__\" \"https://api.example.test/v1/users/42?token=__REDACTED__&page=2\"",
      "apiKey": "__REDACTED__",
      "password": "__REDACTED__"
    },
    "output": "HTTP/1.1 200 OK\nAuthorization: Bearer __REDACTED__\nCookie: session=__REDACTED__\n{\"jwt\":\"__REDACTED_JWT__\",\"id\":42}\npostgres://__REDACTED_CREDS__@db.example.test:5432/app",
    "metadata": { "exit": 0, "endpoint": "/v1/users/42", "status": 200, "aws": "__REDACTED_AWS_KEY__" }
  }
}
```

Session title, before: `Rotate the leaked token sk-synthetic012345678901234567890`.
After: `Rotate the leaked token __REDACTED_API_KEY__`.

Diagnostic log line, before:
`ERROR ... service=... url=https://app.example.test/cb?access_token=synthetic-subagent-token status=401`.
After: `... url=https://app.example.test/cb?access_token=__REDACTED__ status=401`.

Subagent prompt part, before:
`Test the takeover flow with access_token=synthetic-subagent-token against /v1/users/42`.
After: `Test the takeover flow with access_token=__REDACTED__ against /v1/users/42`; agent and
endpoint are preserved.

False-positive guard (unchanged): `GET /api/v1/users/42?page=2 returned 200 in 12ms; token_count=42; user_id=7; password reset endpoint`.

## 6. Regression tests and results

Tests inspect the actual persisted representation (raw `SELECT data ...` text from SQLite),
not only the standalone function.

| Command (package dir) | Result |
| --- | --- |
| `packages/core`: `bun test test/util/redaction.test.ts` | 15 pass, 0 fail |
| `packages/opencode`: `bun test test/session/secret-persistence.test.ts` | 9 pass, 0 fail |
| `packages/core`: `bun test test/event.test.ts test/database-migration.test.ts` | 31 pass, 0 fail |
| `packages/opencode`: `bun test test/session/message-v2.test.ts test/util/log.test.ts` | 38 pass, 0 fail |
| `packages/opencode`: `bun test test/argus/unit/reporting/ test/argus/unit/tool/argus-tools.test.ts` | 96 pass, 0 fail |
| `packages/core`: `bun typecheck` | clean |
| `packages/opencode`: `bun typecheck` | clean |

Coverage added:

- nested tool arguments and nested tool results (objects, arrays, depth),
- bearer/authorization headers, other auth schemes, `Basic`,
- JWTs, provider API keys, AWS keys, GitHub tokens,
- password/key assignment fields and credential-named keys,
- URL query credentials and host userinfo,
- connection strings (PostgreSQL, SMTP),
- private key blocks,
- MCP-shaped tool errors and exception text,
- subagent (`subtask`) prompts and assistant text,
- session title and metadata,
- `session_message` path through the shared encoder,
- reading back through `MessageV2.get` after redaction,
- persisted truncation file (preview keeps the original value),
- persisted storage JSON,
- diagnostic log file on disk,
- false positives (`token_count`, `user_id`, `page`, status codes, endpoints),
- non-mutation of the in-memory event payload used for execution.

Previously slow suites (`revert-compact`, `shell truncation`) still pass with the package's
default longer timeouts; they are unaffected by redaction (re-run individually:
`revert-compact` 7/7, `shell` 24/24 with `--timeout 120000`).

## 7. Session recovery compatibility

- **Same schema, same ordering.** Only string values inside persisted JSON change. Row IDs,
  timestamps, ordering, message/part unions, token accounting and `revert` state are
  unchanged; migrations and `DatabaseMigration` checks still pass.
- **Segment shape preserved.** Redaction replaces values, never removes keys or array
  elements, so `MessageV2.get`, `page`, `stream`, `filterCompacted` and `toModelMessages`
  keep working; the read-back test exercises the application path.
- **Live execution unaffected.** Tool execution, permissions, plugins and the current turn
  use in-memory values. `Session.updatePart` already publishes a `structuredClone`, so the
  projector cannot touch the live part.
- **After reload/compaction the model sees redacted history.** A command that must be
  replayed verbatim after a restart (for example a captured bearer token inside a curl
  command) will contain `__REDACTED__`. This is the intended guarantee, not a regression:
  the value is re-fetched by the tool or supplied again by the operator. Retrying is not
  blocked and no session fails to load.
- **Exports/imports remain compatible.** `opencode export` already redacted; `opencode import`
  now sanitizes old bundles on the way in, so a pre-fix bundle cannot re-seed plaintext.

## 8. Historical exposure and operator remediation

Existing data is **not** rewritten. Anything persisted before this change (`opencode.db`,
its `-wal`/`-shm` companions, `tool-output`, `log`, `storage`, copies/backups) may still hold
secrets until rotated, retained deliberately, or deleted.

Protected evidence boundary (documented separately, not changed here): engagement evidence
and artifacts live in the encrypted Argus store (`packages/opencode/src/argus/storage/encrypted-db.ts`,
`~/.argus`). It intentionally retains raw evidence for verification and is protected by the
master key in the OS keychain. It is not a session-history store and no secret archive is
introduced by this change.

### Safe procedure

1. **Rotate first, then clean.** Any credential that appeared in a session message, tool
   output, log line, truncation file or export bundle must be treated as compromised.
   Rotate target-environment credentials, API keys, session cookies, database passwords and
   cloud/SMTP credentials. Rotation is the only step that makes historical copies harmless.
2. **Inventory without printing secrets.** From `packages/opencode`:

   ```sh
   bun run script/session-secret-audit.ts
   bun run script/session-secret-audit.ts --data /path/to/data --json > audit.json
   ```

   The script is read-only and prints only locations, row IDs, WAL/SHM sizes and credential
   categories. It scans `*.db` (message/part/session_message/session), `tool-output`,
   `log` and `storage`.
3. **Record the decision.** With the engagement owner, choose per artifact: retain (encrypted
   at rest and access-controlled) or destroy. Session deletion is destructive and removes
   recovery/revert ability; it does not by itself remove secrets from WAL or backups.
4. **SQLite WAL / SHM.** WAL frames can hold pre-redaction page images even after a clean
   shutdown. With Argus stopped and no reader open:

   ```sh
   # checkpoint and truncate the WAL, then remove companions if they remain
   sqlite3 "$XDG_DATA_HOME/opencode/opencode.db" 'PRAGMA wal_checkpoint(TRUNCATE); PRAGMA journal_mode=DELETE;'
   rm -f "$XDG_DATA_HOME/opencode/opencode.db-wal" "$XDG_DATA_HOME/opencode/opencode.db-shm"
   # reclaim freed pages that still contain old row images
   sqlite3 "$XDG_DATA_HOME/opencode/opencode.db" 'VACUUM;'
   ```

   Deleting `-wal`/`-shm` while Argus runs can corrupt the database; stop it first. On
   filesystems without secure-delete guarantees (APFS/SSD), treat deleted files as
   recoverable and rely on rotation + full-disk encryption.
5. **Tool-output and logs.** Remove specific files reported by the audit
   (`<data>/tool-output/tool_*`, `<data>/log/*.log`) once their content is no longer needed
   for an active investigation. Log rotation already keeps ten files; purge old copies.
6. **Storage tree.** Review `<data>/storage/session_diff/*.json`; delete or archive the
   specific session IDs that captured secrets.
7. **Backups and exports.** Apply the same decisions to Time Machine/snapshot copies,
   `opencode export` bundles, shared session links (`share_url` — revoke/unshare), and any
   copied `<data>` directories. A backup restores the old plaintext rows.
8. **Verify the fix.** Create a new session, run a tool with a synthetic credential, stop and
   restart Argus, then:

   ```sh
   bun run script/session-secret-audit.ts   # expect affected rows/files: 0 for the new session
   ```

   Also confirm the TUI shows `__REDACTED__` where the credential was, and that the tool’s
   live output during the turn still contained the real value.

Never paste credential values into tickets, reports or chat while doing this work. The audit
script deliberately never prints them.

## 9. Outstanding risks and limitations

- **Best-effort pattern matching.** An opaque, unprefixed secret (for example a random session
  identifier with no `token=` label, or a secret in a language we do not model) can still be
  persisted. Key-based masking covers structured credential fields, not arbitrary prose.
- **Binary/attachment content is not scanned.** Image, PDF, base64 data URLs and
  `data:` attachment bodies stored on file parts are not decoded or redacted.
- **Deliberate over-redaction.** Text that merely looks like an assignment
  (`password=...`, `api_key: ...`) in code samples or search patterns is redacted; the stored
  form is less useful for replay. This is documented and accepted as the safety trade-off.
- **Retrieval of overflow content loses secrets.** `Read`/`Grep` against a truncation file
  returns redacted text by design; the live turn preview is unaffected.
- **No retroactive rewrite.** Old rows, WAL frames and backups remain until the operator
  rotates and cleans them. This change protects new writes only.
- **Out-of-band copies are not covered.** Terminal scrollback, clipboard history, shell
  history, crash dumps, APM/OTel exporters and third-party plugins that log payloads are
  outside this boundary.
- **Performance.** Redaction runs on every persisted part update and costs roughly linear
  time in payload size (measured ~0.66 s for a 4.6 MB synthetic string); normal messages and
  truncation files are far smaller. Streaming text deltas do not hit the persistence
  boundary (only `PartDelta` events, which are not projected).
- **Evidence store unchanged.** Raw evidence can still legitimately contain secrets; that is
  a separate protected boundary and must be reviewed under the evidence-retention policy.
- **Audit tooling is signature-based.** It reports what the same rules detect; it cannot prove
  absence of an unknown credential format.

## 10. Revision 2 — independent review corrections

An independent source review found additional persistence paths after the first
implementation. Revision 2 closes them on the same branch.

### 10.1 Newly discovered persistence boundaries

| Boundary | Problem | Correction |
| --- | --- | --- |
| Diagnostic log extras | `Log.build` serialized `extra` objects with `JSON.stringify` **before** text redaction, so `{"password":"opaque"}` survived | Extras are recursively sanitized with `redactValue` before serialization; message/tags text still passes `redactText` |
| Truncation files with JSON bodies | `Truncate.write` applied text-only rules; a JSON response's credential member could be missed | Whole-document JSON (≤ 8 MB) is parsed, recursively sanitized and re-serialized; otherwise text and JSON-member rules apply |
| Session revert | `projector.sessionRow` persisted `info.revert` (including Git `diff`) verbatim | `revert` is sanitized on the persisted copy; `messageID`, `partID`, `snapshot` and recovery ordering survive |
| Session import | Imported `revert` was not sanitized (messages/parts were) | `importSessionRow` sanitizes `revert`, title and metadata; message/part sanitization moved into exported helpers the command uses |
| `share_url` | Access-bearing read token; policy was undocumented | Kept in its dedicated session column (needed for display/unshare), masked in session text, masked in `--sanitize` exports, classified by the audit; revocation still uses the server-side share secret |
| Structured key gaps | `SENSITIVE_KEYS` missed environment-style names and nested JSON keys were not recognized in text | Normalized suffix strategy plus JSON member rule; false-positive denylist for `compass`, `bypass`, `pass` and pattern-level protection for `token_count`, `user_id`, `page`, `status` |

Additional surfaces covered by Revision 2: error objects whose `cause`/`responseBody` contains
nested JSON credentials; MCP-shaped tool output that is itself a JSON document; session titles
and metadata with environment-style credential keys.

### 10.2 Corrected historical audit coverage

`script/session-secret-audit.ts` now:

- walks parsed JSON recursively (message/part/session_message `data`, session `metadata` and
  `revert`, storage and tool-output JSON files), instead of only running text patterns;
- applies pattern detection to every string value and key-based detection to every
  credential-shaped key, reporting the field path (never the value);
- inspects `session.revert` and classifies `session.share_url` as an access-bearing read token
  in a separate `share_tokens` list;
- validates the requested data directory exists, is a directory and is readable;
- records explicit incomplete-scan reasons: `missing-data-dir`, `unreadable` (files and
  directories), `unreadable-database`, `too-large`, `traversal-limit`, `max-depth`;
- reports `status: complete|partial` in JSON, prints `scan status: PARTIAL`, exits `2` on a
  partial scan and prints `NOT CLEAN` when a partial scan has zero findings;
- reports WAL/SHM presence and size read-only, marks WAL frames `scanned: false` and states
  that a clean active-row scan does not prove stale WAL frames or backups are clean;
- never prints a secret value.

### 10.3 Revision 2 limitations (exact)

- Signature- and key-based auditing is best-effort: it cannot prove the absence of an unknown
  credential format, and it does not decode binary attachments, images, PDFs or base64 data
  payloads.
- Audit depth is capped at 64 and file traversal/scan size at 5,000 files / 64 MiB by default;
  exceeding either marks the scan `partial` (never silently clean).
- Historical WAL frames, `-shm`, backups and previously written rows are **not** rewritten or
  inspected; they require the operator rotation/cleanup procedure in §8.
- Deliberate over-redaction remains: text that looks like `password=…` in code samples or
  search patterns is masked, so replayed history can differ from the live turn.
- After restart/compaction the model replays redacted history; a credential needed verbatim
  must be re-fetched or re-supplied. Live execution is unaffected.
- Redaction happens at persistence boundaries only; process memory, terminal scrollback,
  clipboard, shell history and third-party exporters remain outside this boundary.

### 10.4 Revision 2 test results

- `packages/core`: `bun test test/util/redaction.test.ts` — 25 pass, 0 fail
  (JSON members, nested JSON, HTTP response bodies, environment-style keys, false positives,
  nested JSON inside error causes, idempotency, non-mutation).
- `packages/opencode`: `bun test test/session/secret-persistence.test.ts` — 13 pass, 0 fail
  (adds revert diff raw-bytes test, share URL policy, import rows/revert/messages/parts,
  JSON truncation file, log extras with nested JSON).
- `packages/opencode`: `bun test test/script/session-secret-audit.test.ts` — 7 pass, 0 fail
  (structured JSON detection, revert, share URLs, missing dir, oversized file, traversal limit,
  unreadable file/dir, partial never reported clean).
- `packages/opencode`: `bun test test/util/log.test.ts test/cli/import.test.ts
  test/argus/unit/shared/redaction.test.ts test/argus/unit/reporting/` — 63 pass, 0 fail.
- `packages/opencode`: `bun test test/session/revert-compact.test.ts --timeout 120000` —
  7 pass, 0 fail.
- `packages/opencode`: `bun test test/tool/shell.test.ts --timeout 180000` — 24 pass, 0 fail.
- `packages/core`: `bun test test/event.test.ts test/database-migration.test.ts` — 31 pass,
  0 fail.
- `bun typecheck` clean in `packages/core` and `packages/opencode`; `oxlint` on changed files
  reports 0 errors.

### 10.5 Revision 2 remaining guarantees vs assumptions

Tested: JSON credential members are masked in persisted message/part rows, session metadata,
revert diffs, log files, storage JSON and truncation files; structured environment-style keys
are masked; ordinary identifiers are untouched; the live event payload keeps originals; the
audit detects structured credentials and reports partial scans as partial.

Not proven: unknown credential formats, binary payloads, historical WAL/backup contents, and
future persistence paths that bypass the projector/import/storage helpers.

## 11. Revision 3 — final review corrections

Two remaining review findings were closed without expanding scope.

### 11.1 `summary_diffs` audit coverage

`session_secret-audit.ts` now selects `summary_diffs` from the session table when the column
exists (older databases without it still scan cleanly), parses the stored array and inspects
it with the same recursive logic used for `message.data`, `part.data`, `metadata` and
`revert`. A credential inside `summary_diffs[i].patch` is reported against the exact session
row and field path (e.g. `summary_diffs[0].patch`) with no value printed.

### 11.2 Plain-text assignments use the structured key policy

The text assignment rule no longer carries its own alias list. It captures
`KEY[:=]value`, classifies `KEY` with `isSensitiveKey()` (the same normalized suffix rules as
structured payloads) and masks only the value. Key names, separators, quote style and
comments are preserved. Header keys (`Authorization`, `Proxy-Authorization`, `Cookie`,
`Set-Cookie`) stay with their dedicated rules so the scheme word is not rewritten.

Covered aliases in plain text now include `DB_PASS`, `SMTP_PASS`, `PRIVATE_KEY`,
`SESSION_ID` alongside the earlier `password`/`token`/`secret` family. `token_count`,
`user_id`, `page`, `status`, `compass` and `bypass` remain untouched, `pass` alone is not
treated as a credential, and redaction stays idempotent.

### 11.3 Primitive logger extras and truncation text

`Log.build` now evaluates primitive (string/number/boolean) extras by key name as well as
object-valued extras, so `{ DB_PASS: "…" }`, `{ SMTP_PASS: … }`, `{ PRIVATE_KEY: … }` and
`{ SESSION_ID: … }` are masked in the written log line. The caller's extra object is not
mutated.

`sanitizeForDisk()` in the truncation writer keeps its structured JSON path for whole JSON
documents and falls back to the shared text rules for everything else; the new assignment
classifier therefore protects plain environment/config dumps written to `tool-output` while
the in-memory preview returned to the running turn is unchanged. Because `SESSION_ID` is a
credential-bearing key under the agreed classification, session IDs that appear as log
extras are masked as well; this is a deliberate trade-off against log correlation.

### 11.4 Revision 3 test results

Commands run from the package directories, with synthetic values only:

| Command | Outcome |
| --- | --- |
| `packages/core`: `bun test test/util/redaction.test.ts` | 27 pass, 0 fail |
| `packages/core`: `bun test test/event.test.ts` | 23 pass, 0 fail |
| `packages/opencode`: `bun test test/session/secret-persistence.test.ts` | 14 pass, 0 fail |
| `packages/opencode`: `bun test test/script/session-secret-audit.test.ts` | 8 pass, 0 fail |
| `packages/opencode`: `bun test test/util/log.test.ts test/cli/import.test.ts test/argus/unit/shared/redaction.test.ts test/argus/unit/reporting/` | 85 pass across 8 files (combined run), 0 fail |
| `packages/opencode`: `bun test test/session/message-v2.test.ts test/session/session.test.ts --timeout 30000` | 42 pass, 0 fail |
| `packages/opencode`: `bun test test/session/revert-compact.test.ts --timeout 120000` | 7 pass, 0 fail |
| `packages/opencode`: `bun test test/tool/shell.test.ts --timeout 180000` | 24 pass, 0 fail (re-run in Revision 3) |
| `packages/core` / `packages/opencode`: `bun typecheck` | clean |
| `oxlint` on changed files | 0 errors |

On-disk assertions added: log file contains `DB_PASS=__REDACTED__`, `SMTP_PASS=__REDACTED__`,
`PRIVATE_KEY=__REDACTED__`, `SESSION_ID=__REDACTED__` and none of the synthetic values;
truncation file contains the same masked assignments while the returned preview still holds
the originals; audit output reports `summary_diffs[0].patch` and never the secret value.

### 11.5 Revision 3 CI

- PR #90 final reviewed code head `56a298a2` (three correction commits).
- Workflow run: https://github.com/Olamzkid2005/Argus-/actions/runs/49029511643 —
  **conclusion: success** (15 checks pass, 2 repo-configured skips, 0 failures; includes
  `typecheck`, `lint (javascript)` and `unit (linux)`).
- A report-only commit follows this section; it re-runs the same workflow. Its run URL and
  conclusion are reported on PR #90 and in the delivery message.

### 11.6 Revision 3 remaining limitations

- Signature/key auditing remains best-effort; absence of findings does not prove absence of
  unknown credential formats.
- `summary_diffs` is inspected only when the column exists and rows are readable; a partial
  scan is reported as `partial`, never as clean.
- Headers are intentionally excluded from the generic assignment rule; a non-standard header
  whose value is not recognizable as a token/credential is covered only by the dedicated
  header rules and pattern matching.
- Masking `SESSION_ID` as a log extra reduces log correlation with sessions by design.
- Historical WAL frames, backups and previously written rows remain unmodified and
  uninspected; the operator rotation/cleanup procedure in §8 still applies.

## 12. Branch and commits

- Branch: `fix/p1-session-secret-redaction` (created from verified `origin/master`,
  `c52084bd docs(readme): surface the live-testing runs on the landing page`; not merged).
- `7094ed24` — feat(core): add shared secret redaction for persisted and logged text
- `f4a1ca88` — fix(session): redact credentials at every session persistence boundary
- `9b50b13e` — chore(script): add read-only audit for historical session secrets
- `820d7e61` — fix(core): make secret redaction JSON-aware and expand credential keys
- `550f755b` — fix(session): redact revert diffs, import rows and JSON tool output
- `33823419` — chore(script): make session secret audit structured and completeness-aware
- `6e2c5382` — docs(reports): record review corrections and corrected audit coverage
- `a00f075e` — fix(core): classify plain-text assignments with the shared key policy
- `716a6592` — fix(tool): cover primitive log extras and plain-text truncation config
- `56a298a2` — fix(script): audit session summary_diffs for credentials
- Draft PR: https://github.com/Olamzkid2005/Argus-/pull/90
- This report is the final commit on the branch; the delivery message records its SHA and the
  pushed branch head (all commits above are preserved; no force-push).

## 13. Tested guarantees vs assumptions

Tested (asserted against stored bytes or files):

- Session, message, part and V2 session-message rows no longer contain synthetic bearer
  tokens, JWTs, API keys, passwords, cookies, private keys, connection strings or query
  credentials after a tool/message/error/subagent payload is projected.
- Titles and metadata are sanitized; endpoints, status codes, tool names and parameter names
  survive.
- The event payload used for execution still holds the original values.
- Truncation files, storage JSON and diagnostic log files are sanitized on disk.
- Reading the session back through `MessageV2.get` works and returns sanitized content.
- Ordinary identifiers and non-secret values are not altered.
- Both packages typecheck; event/migration and reporting suites still pass.

Assumptions / not proven:

- All session writes go through the projector or the patched `import`/storage paths. A future
  direct SQL insert that bypasses them would not be sanitized.
- OS keychain, encrypted evidence DB and their verification requirements are unchanged and
  were not re-verified beyond existing tests.
- No production database or real credential was inspected; historical exposure is described
  by procedure, not by a live measurement.
