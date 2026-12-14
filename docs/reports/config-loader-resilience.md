# Configuration Loader Resilience and MCP Entry Isolation

Branch: `feat/browse-integration-spike`
Base: `fd4fc24a05b1ae6307672771ad3514244b62ae95` (confirmed against `origin` before starting)
Scope: prevent one malformed MCP server entry from taking the whole configuration
down, and correct the edge cases in `normalizeMcpServers()`.

Everything below was executed on this machine. Test results are what Bun actually
printed.

---

## 1. Original configuration failure

**Corrected finding.** The Browse spike report claimed a decode failure made the
loader "use defaults". That is wrong, and this work proved it:

`ConfigParse.schema()` **throws synchronously** inside the loader's effect generator
(`loadConfig` in `src/config/config.ts`), so the failure surfaces as a **defect**
(`Cause.hasDies: true`, `Cause.hasFails: false`), not a typed error. The guard in
`loadGlobal`:

```ts
loadGlobal().pipe(
  Effect.tapError((error) => …),
  Effect.orElseSucceed((): Info => ({})),
)
```

only recovers typed failures, so it never runs for a schema error. `Effect.exit` on
the loader with a malformed provider confirms it:

```
hasFails: false hasDies: true
orElseSucceed recovers: false
```

The real behaviour is therefore **all-or-nothing and fatal**: one malformed MCP entry
broke the entire configuration load, so the provider, the selected model and every
other MCP server became unavailable. It was never a silent fallback to defaults; it
was no configuration at all. `docs/reports/browse-integration-spike.md` §2.5 now
carries a correction pointing here.

Where the failure lands, by source:

| Source | Path | Effect of an invalid MCP entry before this change |
| --- | --- | --- |
| Global (`loadGlobal`) | strict `loadFile` → `loadConfig` | defect, cached global effect fails, whole load fails |
| Project (`.opencode/`, walked files) | strict `loadFile` → `loadConfig` | defect, whole load fails |
| Managed (`OPENCODE_TEST_MANAGED_CONFIG_DIR`, mobileconfig) | strict `loadFile`/`loadConfig` | defect, whole load fails |
| `OPENCODE_CONFIG`, `OPENCODE_CONFIG_CONTENT`, remote/well-known, account config | strict `loadConfig` | defect, whole load fails |

So the blast radius was never limited to the file containing the bad entry: it was
the entire resolved configuration.

## 2. Normalization edge cases discovered

Three real defects in the previously shipped `normalizeMcpServers()`:

**A. A direct server named `servers` was destroyed.** The old code treated
`mcp.servers` as the wrapper whenever it was a record, then flattened *its* keys. For
`mcp: { servers: { type: "local", command: ["x"] } }` it produced bogus servers named
`type` and `command` and deleted the real one. A disabled entry named `servers`
(`{ enabled: false }`) became a server called `enabled`.

Fixed by `looksLikeMcpServerSpec()`: `mcp.servers` is only a wrapper when it is not
itself a server spec (a string `type`, or the bare `{ enabled: boolean }` toggle).
Both cases are now tested.

**B. Prototype-chain membership checks.** `if (name in flat)` matches inherited
members, so servers named `constructor`, `toString` or `hasOwnProperty` were always
treated as duplicates and silently dropped. Replaced with `Object.hasOwn(flat, name)`.

**C. `__proto__` assignment.** `flat[name] = entry` with `name === "__proto__"`
rewrites the object's prototype instead of storing data. Entries are now written with
`Object.defineProperty` via `setOwn()`.

**D. Parser-level finding (documented, not changed).** `ConfigParse.jsonc` uses
`jsonc-parser`, which drops an own `__proto__` key and instead **sets the parsed
object's prototype**:

```
servers own keys: []
proto polluted: true
```

That pollution is confined to the parsed object (the global `Object.prototype` is
untouched), and because the flattener uses `Object.entries`/`Object.hasOwn` it cannot
leak into the loaded config — verified by a test asserting the resulting `mcp` map
has a clean prototype and no inherited entry fields. Hardening the discriminator to
own-property checks also stops an inherited `type` from turning a server map into a
single server. Replacing the JSONC parser is out of scope here.

**E. Precedence preserved.** Direct entries still win over nested duplicates and a
warning is still logged; a directly configured server is never overwritten.

## 3. Per-entry validation design

`normalizeLoadedConfig()` now runs two steps inside `loadConfig`, so every source
(global, project, managed, remote, `OPENCODE_CONFIG*`) gets identical behaviour:

1. `normalizeMcpServers()` — flatten `mcp.servers` (Phase 2 fixes above).
2. `isolateMcpEntries()` — validate each `mcp.<name>` independently and drop only
   the invalid ones.

Per-entry validation (`mcpEntryError`) is driven by the discriminator, mirroring
exactly what `ConfigV1.Info` accepts, so the filter can never be more permissive than
the schema:

| Entry shape | Validated against |
| --- | --- |
| `type: "local"` | `ConfigMCPV1.Local` |
| `type: "remote"` | `ConfigMCPV1.Remote` |
| any other `type` | rejected: `unknown type (expected "local" or "remote")` |
| no `type` | `Schema.Struct({ enabled: Boolean })` (disabled-entry semantics) |
| non-object | rejected: `expected an object` |

The filtered object is then still decoded by `ConfigParse.schema(ConfigV1.Info, …)`.
The schema remains the single authority; the filter only removes entries that the
schema would also have rejected. Nothing was made permissive outside `mcp` — a
malformed provider still fails the load, and a test pins that.

Ordering has a deliberate consequence worth stating: because the invalid entry is
dropped *before* merge, a broken project override no longer erases a valid global
server of the same name (covered by a test).

## 4. Error-reporting behaviour

One structured `log.error` per rejected entry, using the existing config logger —
the same channel the loader already uses for `Ignoring MCP config entry without type`
and for load failures. No new diagnostics subsystem.

Real output from a live run (temp config dir containing the user's servers plus a
deliberately invalid entry):

```
ERROR service=config path=/tmp/…/opencode.json server=broken-entry \
  reason=missing required key "command" skipped=true loaded=["vision","rea","browse"]
  skipped invalid MCP server entry
```

That carries every field the brief asks for: source, server name, validation failure,
`skipped`, and which siblings loaded.

**Secret safety.** Effect's standard formatter embeds the *received value* in some
messages — `Expected array, got "nope"`, and for a root-level union failure the whole
object. Emitting those verbatim would copy `environment` values, headers, OAuth
`clientSecret`s and `Authorization` headers into logs. `describeMcpEntryError()`
therefore reports **issue paths only**:

- `Missing key` → `missing required key "<field>"`
- any issue with a path → `invalid value at "<field>"`
- root-level messages (the ones that quote values) are discarded
- nothing usable → `invalid MCP server configuration`

A test feeds entries carrying `sk-live-SECRET` in headers, `environment` and
`oauth.clientSecret` and asserts the reason contains neither `SECRET` nor `sk-live`,
while still naming the offending field. The core logger's own `Redaction` layer
(bearer/api-key/JWT/cookie patterns) remains as defence in depth.

## 5. Tests added

24 new cases in `packages/opencode/test/config/config.test.ts`, all asserting the
**loaded configuration** via `Config.use.get()`, not a helper's return value:

| # | Requirement | Test |
| --- | --- | --- |
| 1 | Valid direct entries | loads valid direct local and remote MCP entries |
| 2 | Valid nested entries | loads valid nested mcp.servers entries |
| 3 | Mixed direct + nested | keeps direct entries alongside nested mcp.servers entries |
| 4 | Direct precedence | a direct MCP entry wins over a nested duplicate |
| 5 | Direct server named `servers` | treats a direct server named servers as a server… / disabled variant |
| 6 | Prototype names | `constructor`, `toString`, `hasOwnProperty` (+ direct `toString`), `__proto__` |
| 7 | Invalid direct + valid | skips an invalid direct MCP entry and keeps its siblings |
| 8 | Invalid nested + valid | skips an invalid nested MCP entry and keeps its siblings |
| 9 | Invalid local | skips local MCP entries with missing or wrongly typed fields |
| 10 | Invalid remote | skips remote MCP entries with missing or wrongly typed fields |
| 11 | Malformed container | skips a malformed mcp.servers container… / skips non-object values inside mcp.servers |
| 12 | Empty MCP | accepts an empty mcp map |
| 13 | Provider preserved | keeps provider and model when a sibling MCP entry is invalid |
| 14 | Model preserved | same test |
| 15 | Global | does not lose unrelated global settings to an invalid MCP entry |
| 16 | Project | skips an invalid project MCP entry and keeps project settings / does not remove a valid global server |
| 17 | Managed | skips an invalid managed MCP entry and keeps managed settings |
| 18 | Backward compatibility | the five original `mcp.servers` tests are retained and still pass |
| — | Disabled semantics | preserves disabled MCP entries in both shapes |
| — | Non-MCP stays strict | still rejects a malformed provider while isolating MCP entries |
| — | Diagnostics redaction | MCP rejection reasons never echo secrets |

## 6. Tests executed and results

| Command | Result |
| --- | --- |
| `bun run typecheck` (`packages/opencode`) | **PASS**, clean |
| `bunx oxlint` on `src/config/config.ts`, `test/config/config.test.ts`, `test/mcp/fixtures/discovery-runner.ts` | **0 errors**; `src/config/config.ts` 0 warnings; remaining warnings are pre-existing (all 10 in `config.test.ts` reproduce on the base commit) |
| `bun test --timeout 30000 test/config test/mcp` | **251 pass, 3 skip, 0 fail** (14 files) |
| `bun test --timeout 30000 test/config/config.test.ts` | **118 pass, 0 fail** |

The 30 s timeout is the repository's configured value (`packages/opencode/package.json`
`test` script). At Bun's 5 s default the unrelated
`remote well-known config can use FetchHttpClient layer` flakes; it takes ~5.16 s and
passes on the base commit too, so that is pre-existing timing sensitivity.

`bun test test/argus/unit/browser*` was **not** re-run for this change: no browser or
verifier file was touched.

## 7. Existing MCP integration regression

Verified live with the user's real configuration **plus** a deliberately invalid
`broken-entry` added to the same file (written to a temp config dir via
`OPENCODE_CONFIG_DIR`; the user's own file was not modified):

| Check | Result |
| --- | --- |
| `mcp.servers.browse` accepted | yes — `mcp` resolved to `vision,rea,browse` |
| Existing direct entries accepted | yes — `vision`, `rea` both present |
| Browse's tools discovered | **26 tools**, e.g. `browse_status`, `browse_tabs`, `browse_navigate` |
| Invalid sibling does not block Browse | `browse=connected`, `rea=connected` with `broken-entry` present in the same file |
| Valid provider available | `argus-local-qwen3-8b` present |
| Rejected entry absent + diagnosed | `broken-entry` dropped, `skipped invalid MCP server entry` logged with source/server/reason |
| `argus mcp list` | `✓ browse connected`, `✓ rea connected` (3 servers, `broken-entry` not listed) |

`vision` reports `failed` for its own pre-existing reason (its Python server exceeds
the 30 s MCP handshake timeout on this machine) and is unrelated to this change.

Browse was not reinstalled and the Chrome pairing was not touched.

## 8. Files changed

| File | Change |
| --- | --- |
| `Argus-Tui/packages/opencode/src/config/config.ts` | `looksLikeMcpServerSpec()`, hardened `normalizeMcpServers()`, `setOwn()`, `describeMcpEntryError()`, `mcpEntryError()`, `isolateMcpEntries()`, wired into `normalizeLoadedConfig()` |
| `Argus-Tui/packages/opencode/test/config/config.test.ts` | 24 new cases; old block replaced with the expanded suite |
| `Argus-Tui/packages/opencode/test/mcp/fixtures/discovery-runner.ts` | explicit `InstanceContext` cast (pre-existing typecheck failure on the branch) |
| `docs/reports/browse-integration-spike.md` | correction of the §2.5 "falls back to defaults" claim |
| `docs/reports/config-loader-resilience.md` | this report |

Not touched: `src/mcp/**`, `src/argus/**` (including `browser/`), `argus-workers/**`,
`packages/core/**`, Playwright dependencies, Chrome pairing.

## 9. Commits and remote status

| SHA | Message |
| --- | --- |
| `47f47fae` | `fix(test): type the discovery probe's instance context` |
| `b5c28615` | `fix(config): validate MCP server entries individually` |
| `d3889fd6` | `test(config): cover MCP entry isolation and normalisation` |
| _(this report)_ | `docs: record the config loader resilience work` |

Branch `feat/browse-integration-spike`, pushed to `origin`. No force-push, no merge.

## 10. Remaining limitations

1. **Non-MCP configuration is still all-or-nothing.** A malformed provider, model or
   agent kills the whole load (by design here — the brief requires strict behaviour
   outside `mcp`). The defect-vs-typed-error imbalance behind it is unfixed: schema
   throws become defects, so `orElseSucceed` in `loadGlobal` is effectively dead code
   for config errors. Worth converting those throws to typed failures separately.
2. **Diagnostics go to logs only.** A rejected entry does not appear in
   `argus mcp list` / `MCP.Service.status()`, because it is dropped before the MCP
   manager ever sees it. Surfacing it there would need either a new field on
   `ConfigV1.Info` or a diagnostics registry — deliberately not added, to avoid a
   second subsystem.
3. **`jsonc-parser` sets the prototype for a `__proto__` key** (§2D). Contained and
   tested, but not repaired; a parser swap or a pre-scan would be the real fix.
4. **Entry names are logged verbatim.** Server names are not secret, but a name
   crafted to look like a credential would be redacted by the logger's pattern rules
   only.
5. **`isolateMcpEntries` runs per file, before merge.** Two files each contributing an
   invalid entry produce one diagnostic each; there is no aggregated summary.
6. **No timeout/isolation test for the MCP manager itself** — this work is restricted
   to configuration loading, so a *valid* entry that fails to spawn still surfaces as
   `failed` status from the MCP layer, unchanged.
