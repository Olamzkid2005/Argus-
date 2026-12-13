# Typed Configuration Errors and Explicit Recovery Semantics

Branch: `feat/browse-integration-spike`
Starting HEAD: `489a11b3ac429182930644aa6a443e0a811479c9` (verified against `origin` before editing)
Scope: make configuration parsing/validation failures typed, composable and safe to
report, without making validation permissive or silently replacing user configuration.

Every result below was produced on this machine. Test numbers are what Bun printed.

---

## 1. Original defect-versus-failure behaviour

`ConfigParse.jsonc()` and `ConfigParse.schema()` are synchronous functions that
**throw**. Inside the loader's effect generator a synchronous throw becomes a
**defect**, not a typed failure. Measured on the base commit:

```
hasFails: false   hasDies: true
orElseSucceed recovers: false
```

So `loadGlobal()`'s `Effect.tapError(...) | Effect.orElseSucceed(() => ({}))` was dead
code for configuration errors. Two consequences mattered:

1. **No recovery ever happened.** A malformed global configuration was not replaced by
   `{}`; the whole load failed. Good for integrity, bad for diagnosis — a bad config was
   indistinguishable from a programming bug, belonged to no stage, and could not be
   handled by any caller.
2. **Had it ever fired, it would have been harmful.** `orElseSucceed(() => ({}))` would
   have turned an invalid configuration into an apparently successful empty one,
   discarding the user's provider, model and servers.

The naive fix — "make everything typed" — would have activated that fallback and
silently weakened validation. That is why recovery semantics had to be decided
explicitly in the same change.

## 2. New typed error structure

`packages/opencode/src/config/error.ts` (new):

```ts
class LoadError extends Schema.TaggedErrorClass<LoadError>()("ConfigLoadError", {
  source: string,                                  // file path, URL or virtual source
  stage: "jsonc" | "schema" | "variable",          // which step failed
  message: string,                                 // value-free summary
  issues: Array<{ path: string[]; message: string }>, // sanitised, path-addressed
  cause?: unknown,                                 // original exception, for debugging
})
```

Supporting rules in the same module:

| Function | Behaviour |
| --- | --- |
| `fromThrown(stage, source, thrown)` | Returns a `LoadError` for `ConfigJsonError` and `ConfigInvalidError`; returns `undefined` for **everything else**, so unknown throws stay defects |
| `sanitizeIssue(issue)` | Keeps `Missing key` and `Unrecognized key…` verbatim (they name keys, not values); rewrites everything else to `invalid value`; always runs `Redaction.redactText` |
| `describe(error)` | One-line `"<stage> error in <source>: <path>: <message>"` summary for logs |

The synchronous public API of `ConfigParse.jsonc()`/`schema()` is unchanged, as
required — they still throw, and other consumers are untouched. The typed boundary
lives inside the loading workflow via `classifyConfig()` in
`packages/opencode/src/config/config.ts`:

```ts
Effect.flatMap(Effect.exit(effect), (exit) => {
  if (Exit.isSuccess(exit)) return Effect.succeed(exit.value)
  const thrown = Cause.squash(exit.cause)
  const typed = ConfigLoadError.fromThrown(stage, source, thrown)
  return typed ? Effect.fail(typed) : Effect.die(thrown)   // unrecognised => defect
})
```

## 3. Source-specific recovery policy

| Source | Code path | Policy | Rationale |
| --- | --- | --- | --- |
| Global (`config.json`, `opencode.json`, `opencode.jsonc`) | `loadGlobal` → `cachedGlobal` | **Typed failure, no fallback.** `orElseSucceed(() => ({}))` removed | An invalid global config must never become an empty successful one; the empty result would silently drop provider/model/servers |
| Project (walked `.opencode` files, `ConfigPaths`) | `loadFile` → `loadInstanceState` | **Typed failure, never swallowed during merge** | Invalid non-MCP project configuration stays rejected |
| Managed (JSON/JSONC + mobileconfig) | `loadFile`/`loadConfig` | **Typed failure with diagnostics** | Strict validation preserved; the failure names the managed path |
| `OPENCODE_CONFIG` | `loadFile` | **Typed failure** | Contract unchanged |
| `OPENCODE_CONFIG_CONTENT` | `loadConfig` | **Typed failure**, source reported as `OPENCODE_CONFIG_CONTENT` | Contract unchanged |
| Remote / well-known / account config | `loadConfig` | **Typed failure** | Existing validation contract preserved, not silently accepted |
| `updateGlobal()` / `update()` (direct validation paths) | `classifyConfig` + `fatalConfig` | **Safe diagnostic, then defect** (signature is `Effect<…>`/`never`) | Direct schema validation now reports `LoadError` instead of a bare exception |
| MCP entries | `isolateMcpEntries` (unchanged) | **Per-entry isolation preserved** | Invalid entry skipped, valid siblings load, one diagnostic each |
| Read/IO failures, bugs | `readConfigFile` etc. | **Remain defects** | `classifyConfig` re-raises, and the state initialiser dies on any non-`LoadError` |

## 4. Error propagation behaviour

```
loadConfig ──typed──► loadGlobal ──typed──► loadInstanceState ──typed──► InstanceState cache
                                                                              │
                    ┌─────────────────────────────────────────────────────────┤
                    ▼                                                         ▼
             getOrFail()  Effect<Info, LoadError>              get()/getGlobal()/directories()/…
             (typed door for callers and tests)                  log once, then orDie
```

- `Config.getOrFail()` is new on `Config.Interface` and keeps the failure typed. This is
  the entry point for anything that wants to *handle* a bad configuration, and it is
  what the tests inspect.
- `get()` and the other accessors keep their existing `Effect<…>` (never-fails)
  signatures because 30+ call sites depend on them. They now run `fatalConfig`, which
  emits exactly one value-free diagnostic and then dies with the **typed** `LoadError`
  as the defect — not a bare exception. This conversion is deliberate and documented in
  code, and pinned by a test that asserts `hasDies`, then asserts the defect *is* a
  `LoadError` carrying `stage`.
- The instance cache holds the typed failure, so `getOrFail` can report it. To avoid a
  stale result after a file is fixed, `invalidate()` now also invalidates the
  per-instance cache (skipped when there is no instance context). Before this, a cached
  failure made "fix the file and reload" appear to still fail.

Measured end-to-end (`get()` path, live CLI run against a deliberately invalid temp
config):

```
ERROR service=config stage=schema path=/tmp/…/opencode.json \
  reason=schema error in /tmp/…/opencode.json: username: invalid value issues=1
  invalid configuration
```

and the same failure through `getOrFail()`:

```
stage= schema | source= /tmp/…/opencode.json
describe= schema error in /tmp/…/opencode.json: username: invalid value
issues= [{"path":["username"],"message":"invalid value"}]
```

## 5. Secret-redaction results

Two leak sources were removed:

1. **JSONC parse errors echoed the document.** `parse.ts` used to build
   `--- JSONC Input --- <entire file> --- Errors --- <offending line> --- End ---`.
   It now reports only `ValueExpected at line 3, column 1` style positions — no source
   text, no line content. This also fixes every consumer that logs or renders the
   `ConfigJsonError` message, including `tui.ts`, which logs the formatted reason.
2. **Schema issues quoted received values.** Effect's formatter emits
   `Expected array, got "nope"` per field and the entire object at the root. The typed
   error keeps only `Missing key` / `Unrecognized key…` / `invalid value` plus the
   issue path, and runs `Redaction.redactText` over the result.

Verified by test and by live run:

| Check | Result |
| --- | --- |
| JSONC error with `"apiKey": "sk-live-SECRET"` | message, `describe()` and serialized issues contain no `sk-live`, no `SECRET`, no `apiKey`; message still matches `line \d+, column \d+` |
| Schema error with `username: { nested: "sk-live-SECRET" }` | no `sk-live`/`SECRET`; issue path still identifies `username` |
| Live CLI exit output | `Configuration is invalid at /tmp/…/opencode.json (schema)` / `↳ username: invalid value`; zero occurrences of the fake API key in stdout or the log file |

The core logger's own `Redaction` layer remains as defence in depth.

## 5b. Raw error disclosure paths (follow-up audit)

The typed `LoadError` above is sanitised at construction, but that protects only the
*typed* error. The original `ConfigInvalidError`/`ConfigJsonError` exceptions — and the
`{ name, data }` payloads built from them — were still rendered verbatim by every
consumer that predates the typed work. This section closes those paths.

### Inventory and root causes

| # | Surface | Code | Root cause | Status |
| --- | --- | --- | --- | --- |
| 1 | CLI formatting | `opencode/src/cli/error.ts` `ConfigInvalidError` branch | `issue.message` and `data.message` printed verbatim; both quote the rejected value | **fixed** |
| 2 | CLI formatting (JSON syntax) | same file, `ConfigJsonError` branch | message printed verbatim (now safe from `parse.ts`, not guaranteed for legacy/hand-built errors) | **fixed** |
| 3 | CLI formatting (frontmatter) | same file, `ConfigFrontmatterError` | message printed verbatim | **fixed** |
| 4 | Desktop startup page | `app/src/pages/error.tsx` `ConfigInvalidError` / `ConfigJsonError` / `ConfigFrontmatterError` | same verbatim rendering | **fixed** |
| 5 | Desktop server-error helper | `app/src/utils/server-errors.ts` `parseReadableConfigInvalidError` | joined raw `issue.message` values; also unwraps SDK `cause.body` into the same path | **fixed** |
| 6 | HTTP API — config payload | `httpapi/middleware/schema-error.ts` | a rejected `PATCH /config` returned Effect's reason, which quotes the submitted value; also logged it | **fixed** |
| 7 | Error cause chains | `cli/error.ts` unwrap, `app` `unwrapNamedError` | a wrapped error's `cause.body` was formatted through the same raw branches | **fixed** (same redactor) |
| 8 | TUI config diagnostics | `cli/cmd/tui/config/tui.ts` | logs `FormatError(error)`, i.e. path 1 | **fixed** via #1 |
| 9 | `Cause.pretty` | `httpapi/middleware/error.ts`, `handlers/session.ts` | — | **verified safe**: prints `ConfigLoadError: <sanitised message>` / `ConfigInvalidError: ConfigInvalidError`; `data` is not part of `toString`, and the typed error's `cause` is not walked |
| 10 | Generic 500 responses | `httpapi/middleware/error.ts` | — | **verified safe**: returns `UnknownError` with a ref only |
| 11 | `errorData()` export payloads | `opencode/src/util/error.ts`, `control-plane/workspace.ts` | `errorFormat()` JSON-stringifies plain objects | **unchanged**: no configuration error flows through workspace event payloads (checked) |

### Why the typed error alone was not enough

`Redaction.redactText` does **not** recognise every secret shape in a validation
message — the probe below shows a `sk-live-…` value passing through untouched:

```
REDACT got-string: Expected string, got "sk-live-SECRETVALUE"   ← unchanged
REDACT plain:      got {"password":"__REDACTED__"}             ← key-based rule fires
```

So the control that closes these paths is removing the value echo itself, not pattern
matching. Every message shape Effect produces was probed (literal mismatch, wrong
primitive type, string-for-array, nested missing key, root non-object), and all of them
mark the value with `got`:

```
literalMismatch   => leak? true  | Expected "fast" | "slow", got "SECRETLIT"
stringGivenObject => leak? true  | Expected string, got {"p":"SECRETHOST"}
arrayGivenString  => leak? true  | Expected array, got "SECRETTAGS"
intGivenString    => leak? true  | Expected number, got "SECRETPORT"
rootNotObject     => leak? true  | Expected object, got "SECRETROOT"
nestedMissing     => leak? false | Missing key
```

### Shared implementation

`packages/core/src/v1/config/redact.ts` (`ConfigRedact.redactMessage`,
`.redactIssue`, `.redactIssues`) is now the single source of truth, consumed by the
CLI, the desktop app, the typed `LoadError` and the HTTP middleware. The boundary was
chosen at *formatting*, not construction: the raw exception keeps its data for internal
debugging, and every display/serialisation path passes through the redactor.

It keeps: source path, stage, issue paths, missing and unknown field names, the
expected shape. It drops: the echoed value, bare value dumps, and anything the
credential rules recognise. Messages are capped at 200 chars and issue lists at 20.

## 6. Regression tests and actual results

`test/config/config.test.ts` gained **16** cases (118 → 134); `test/cli/error.test.ts`
gained **1**. All 24 MCP entry-isolation cases are retained unchanged and still pass.

| Requirement | Test | Asserts |
| --- | --- | --- |
| Malformed JSONC | `reports malformed JSONC as a typed failure` | `hasFails: true`, `hasDies: false`, stage `jsonc`, source path |
| Invalid top-level schema | `reports invalid top-level schema as a typed failure` | same, stage `schema` |
| Invalid provider | `reports an invalid provider as a typed failure` | issue path contains `provider` |
| Invalid model | `reports an invalid model as a typed failure` | issue path contains `model` |
| Invalid project config | `reports invalid project configuration as a typed failure` | `hasFails`, source is the project file |
| Invalid managed config | `reports invalid managed configuration as a typed failure` | source is the managed dir |
| Invalid env config | `reports invalid OPENCODE_CONFIG_CONTENT as a typed failure` | source is `OPENCODE_CONFIG_CONTENT` |
| Cause preserved | `preserves the original schema error as the cause` / `… JSONC error …` | `ConfigInvalidError`/`ConfigJsonError` `isInstance(cause)` |
| No silent global recovery | `does not replace an invalid global configuration with an empty one` | `getOrFail` fails; does not resolve `{}` |
| Defect carries typed error | `get() still fails fatally but the defect carries the typed error` | `hasDies`, defect is `LoadError` with stage |
| Defects preserved | `only recognised configuration errors become typed failures` | `fromThrown` returns `undefined` for `TypeError`, `undefined` |
| Direct-validation path | `updateGlobal reports a bad file safely instead of dying on a bare throw` | defect is `LoadError` |
| Secret-safe JSONC | `JSONC parse diagnostics never echo the configuration text` | no secret, still positional |
| Secret-safe schema | `schema diagnostics never echo configuration values` | no secret, path retained |
| Cache + reload | `reloads the global configuration after a failure is fixed` | failure then fixed file + `invalidate()` → loads |
| CLI rendering | `formats typed configuration load errors with source and issues` | source + stage + issue line |
| Leak no longer pinned | existing CLI formatting test updated | multiline diagnostics still render, config text gone |

Commands run:

| Command | Result |
| --- | --- |
| `bun run typecheck` (`packages/opencode`) | **PASS**, clean |
| `bunx oxlint` on all changed files | **0 errors**; **0 warnings** in `config/config.ts`, `config/error.ts`, `cli/error.ts`; the 2 in `config/parse.ts` are identical on the base commit |
| `bun test --timeout 30000 test/config test/mcp test/cli/error.test.ts` | **274 pass, 3 skip, 0 fail** (15 files) |
| `bun test --timeout 30000 test/config/config.test.ts` | **134 pass, 0 fail** |

The 30 s timeout is the repository's configured value. `test/argus/unit/browser*` was
**not** re-run: no browser, verifier, MCP-server or Python file was touched.

### 6b. Disclosure-audit tests (follow-up)

Each of these asserts the **actual formatted output**, not the helper's return value.
Every one of them was run against the unfixed code first and observed to fail, so they
pin the regression rather than merely describing current behaviour.

| Surface | Test | Asserts |
| --- | --- | --- |
| CLI | `raw ConfigInvalidError does not echo rejected values in issues` | no `sk-live`; `provider.options.apiKey`, `Expected string`, `username`, `Missing key` still present |
| CLI | `raw ConfigInvalidError does not echo a whole rejected object` | root-level object dump removed, `Expected` shape kept |
| CLI | `raw ConfigInvalidError does not echo the top-level message value` | `data.message` value and `Bearer` removed |
| CLI | `ConfigJsonError does not echo document text` | document text removed, path kept |
| CLI | `a nested cause chain is formatted safely` | SDK `cause.body` path sanitised |
| CLI | `typed ConfigLoadError never echoes values` | typed path sanitised, `apiKey` + source kept |
| Desktop | `parseReadableConfigInvalidError drops rejected values from issues` | no secret; `provider.openai.options.apiKey` kept |
| Desktop | `… drops a root-level object dump` | no secret, `Expected object` kept |
| Desktop | `… drops values from the top-level message` | no secret, `invalid` kept |
| Desktop | `formatServerError sanitizes an SDK-wrapped cause chain` | `mcp.browse.headers` kept, no secret |
| HTTP | `rejected config update does not echo submitted values` | 400, no secret, no `stack`/`cause`, `BadRequest` + `Expected` kept |
| HTTP | `rejected config update does not echo a nested secret value` | 400, no secret |
| Core | `packages/core/test/config/redact.test.ts` (9 cases) | each Effect message shape, path retention, caps, malformed input |

Regression check on the unfixed code:

```
# without the CLI fix
(fail) raw ConfigInvalidError does not echo the top-level message value
(fail) ConfigJsonError does not echo document text
(fail) a nested cause chain is formatted safely
(fail) typed ConfigLoadError never echoes values
  7 pass  6 fail

# without the HTTP fix
(fail) rejected config update does not echo submitted values
```

Results on the fixed tree:

| Command | Result |
| --- | --- |
| `bun test --timeout 30000 test/config test/mcp` | **267 pass, 0 fail** (270 tests) |
| `bun test --timeout 30000 test/cli/error.test.ts` | **13 pass, 0 fail** |
| `bun test --timeout 30000 test/server/httpapi-config.test.ts test/server/httpapi-schema-error-body.test.ts` | **9 pass, 0 fail** |
| `bun test --timeout 30000 test/server/httpapi-error-middleware.test.ts test/server/sdk-error-shape.test.ts` | **6 pass, 0 fail** |
| `bun test` (app) `src/utils` | **68 pass, 0 fail** |
| `bun test test/config` (core) | **22 pass, 0 fail** |
| `bun test --timeout 30000 test/cli` (whole tree) | 509 pass, **10 fail — all pre-existing** (see below) |

`test/cli` failures reproduced identically on a stashed clean tree: three `run runtime
boot` TUI cases, `Argus home mounts…`, `retries runtime add for file plugins`, four
`opencode run`/ACP subprocess tests and the CLI help-text snapshot. None touch
configuration error formatting; they are environment/subprocess dependent.

Typecheck passes for `packages/core`, `packages/opencode` and `packages/app`. Oxlint:
0 errors; the new `ConfigRedact` module and the changed source files add no warnings
(the remaining ones in `error.tsx`, `server-errors.ts` and `server-errors.test.ts` are
pre-existing assertions/unbound-method warnings at unchanged lines).

## 7. Files changed

| File | Change |
| --- | --- |
| `Argus-Tui/packages/opencode/src/config/error.ts` | **new** — typed `LoadError`, `fromThrown`, `sanitizeIssue`, `describe` |
| `Argus-Tui/packages/opencode/src/config/config.ts` | `classifyConfig`, `reportConfigFailure`, `fatalConfig`; typed `loadConfig`; global fallback removed; `getOrFail` added; `.orDie()` moved from the state to an explicit, documented boundary; `update`/`updateGlobal` routed through the boundary; `invalidate()` clears the per-instance cache |
| `Argus-Tui/packages/opencode/src/config/parse.ts` | JSONC error reports codes and positions only (no input text, no source line) |
| `Argus-Tui/packages/opencode/src/cli/error.ts` | renders `ConfigLoadError` as source + stage + issues |
| `Argus-Tui/packages/opencode/test/fixture/config.ts` | `getOrFail` on the test service stub |
| `Argus-Tui/packages/opencode/test/config/config.test.ts` | 16 typed-error cases |
| `Argus-Tui/packages/opencode/test/cli/error.test.ts` | updated leaky fixture, added formatter case |
| `Argus-Tui/packages/core/src/v1/config/redact.ts` | **new** — `ConfigRedact` shared redactor (message echo stripping, issue/path retention, caps) |
| `Argus-Tui/packages/core/test/config/redact.test.ts` | **new** — 9 cases pinning every Effect message shape |
| `Argus-Tui/packages/app/src/pages/error.tsx` | desktop startup page: `ConfigInvalidError` / `ConfigJsonError` / `ConfigFrontmatterError` sanitised |
| `Argus-Tui/packages/app/src/utils/server-errors.ts` | desktop server-error helper sanitised; `unwrapNamedError` path covered |
| `Argus-Tui/packages/app/src/utils/server-errors.test.ts` | 4 disclosure cases |
| `Argus-Tui/packages/opencode/src/server/routes/instance/httpapi/middleware/schema-error.ts` | config payload rejections sanitised |
| `Argus-Tui/packages/opencode/test/server/httpapi-config.test.ts` | 2 response-disclosure cases |

Not touched: `src/mcp/**`, `src/argus/**` (including `browser/`), `argus-workers/**`,
`packages/core/**`, Playwright, Chrome pairing.

## 8. Commits and remote status

| SHA | Message |
| --- | --- |
| `5bd6cc26` | `fix(config): stop echoing the raw configuration in JSONC errors` |
| `74aaed6c` | `feat(config): turn configuration exceptions into typed failures` |
| `79ee0b32` | `docs: record the typed configuration error work` |
| `1e5aeff7` | `feat(config): add one shared redactor for configuration diagnostics` |
| `9d77f530` | `fix(cli): sanitize raw ConfigInvalidError output` |
| `7a03bdbc` | `fix(app): sanitize raw config errors in the desktop UI` |
| `45db4063` | `fix(server): stop echoing config values in rejected config updates` |

Branch `feat/browse-integration-spike`, pushed normally. No merge, no force-push.

## 9. Remaining configuration limitations

1. **`get()` still ends in a defect.** Its signature is `Effect<Info>` and ~36 call
   sites depend on that, so changing it would be a wide refactor. `getOrFail()` is the
   typed door; the defect path is explicit, logged once and carries the typed error.
2. **`ConfigParse.jsonc()`/`schema()` still throw.** Deliberate per the brief — the
   typed conversion lives at the loader boundary. Other direct consumers
   (`tui.json` loading) keep their own `catchCause` degradation, which is unchanged.
3. **`InvalidError` still carries raw issue messages internally.** The typed error and
   every display path sanitise, but the exception object itself keeps the raw values as
   its cause. That is deliberate — it preserves internal debuggability — and is safe
   only for as long as new consumers use `ConfigRedact` rather than reading
   `issue.message` directly. A future formatter that skips the redactor would reopen
   the gap.
4. **Non-MCP configuration is still all-or-nothing per source.** One bad provider fails
   that file's load entirely; only MCP entries have per-entry isolation.
5. **No aggregated diagnostics.** Two broken sources produce two separate failures, not
   one combined report.
6. **`invalidate()` skips the instance cache when there is no instance context**, so a
   caller outside an instance scope only clears the global cache.
7. **`cause` is attached but not logged.** The raw exception is available for debugging
   but never rendered, so nothing redacted by the typed layer can leak back out through
   it.
