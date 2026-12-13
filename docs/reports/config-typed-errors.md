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

Not touched: `src/mcp/**`, `src/argus/**` (including `browser/`), `argus-workers/**`,
`packages/core/**`, Playwright, Chrome pairing.

## 8. Commits and remote status

| SHA | Message |
| --- | --- |
| `5bd6cc26` | `fix(config): stop echoing the raw configuration in JSONC errors` |
| `74aaed6c` | `feat(config): turn configuration exceptions into typed failures` |

Branch `feat/browse-integration-spike`, pushed normally.
Verified remote head: `74aaed6c9696ea25d8fc4fda24ba5c98728bd04f` (matches local). No
merge, no force-push.

## 9. Remaining configuration limitations

1. **`get()` still ends in a defect.** Its signature is `Effect<Info>` and ~36 call
   sites depend on that, so changing it would be a wide refactor. `getOrFail()` is the
   typed door; the defect path is explicit, logged once and carries the typed error.
2. **`ConfigParse.jsonc()`/`schema()` still throw.** Deliberate per the brief — the
   typed conversion lives at the loader boundary. Other direct consumers
   (`tui.json` loading) keep their own `catchCause` degradation, which is unchanged.
3. **`InvalidError` still carries raw issue messages.** The typed error holds sanitised
   copies, but a consumer that formats the raw exception directly (the CLI's
   `ConfigInvalidError` branch) could still render values from the user's own file.
   Sanitising at construction would need a change in `packages/core`, left out of scope.
4. **Non-MCP configuration is still all-or-nothing per source.** One bad provider fails
   that file's load entirely; only MCP entries have per-entry isolation.
5. **No aggregated diagnostics.** Two broken sources produce two separate failures, not
   one combined report.
6. **`invalidate()` skips the instance cache when there is no instance context**, so a
   caller outside an instance scope only clears the global cache.
7. **`cause` is attached but not logged.** The raw exception is available for debugging
   but never rendered, so nothing redacted by the typed layer can leak back out through
   it.
