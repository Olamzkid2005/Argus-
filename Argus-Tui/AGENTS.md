- To regenerate the JavaScript SDK, run `./packages/sdk/js/script/build.ts`.
- The default branch in this repo is `master`.
- Local `main` ref may not exist; use `master` or `origin/master` for diffs.

## Commits and PR Titles

Use conventional commit-style messages and PR titles: `type(scope): summary`.

Valid types are `feat`, `fix`, `docs`, `chore`, `refactor`, and `test`. Scopes are optional; use the affected package or area when helpful, e.g. `core`, `opencode`, `tui`, `app`, `desktop`, `sdk`, or `plugin`.

Examples: `fix(tui): simplify thinking toggle styling`, `docs: update contributing guide`, `chore(sdk): regenerate types`.

## Style Guide

### General Principles

- Keep things in one function unless composable or reusable
- Do not extract single-use helpers preemptively. Inline the logic at the call site unless the helper is reused, hides a genuinely complex boundary, or has a clear independent name that improves the caller.
- Avoid `try`/`catch` where possible
- Avoid using the `any` type
- Use Bun APIs when possible, like `Bun.file()`
- Rely on type inference when possible; avoid explicit type annotations or interfaces unless necessary for exports or clarity
- Prefer functional array methods (flatMap, filter, map) over for loops; use type guards on filter to maintain type inference downstream
- In `src/config`, follow the existing self-export pattern at the top of the file (for example `export * as ConfigAgent from "./agent"`) when adding a new config module.

Reduce total variable count by inlining when a value is only used once.

```ts
// Good
const journal = await Bun.file(path.join(dir, "journal.json")).json()

// Bad
const journalPath = path.join(dir, "journal.json")
const journal = await Bun.file(journalPath).json()
```

### Destructuring

Avoid unnecessary destructuring. Use dot notation to preserve context.

```ts
// Good
obj.a
obj.b

// Bad
const { a, b } = obj
```

### Imports

- Never alias imports. Do not use `import { foo as bar } from "..."` or renamed imports like `resolve as pathResolve`.
- Never use star imports. Do not use `import * as Foo from "..."` or `import type * as Foo from "..."`.
- If a namespace-style value is needed, import the module's own exported namespace by name, for example `import { Project } from "@opencode-ai/core/project"`, then reference `Project.ID`.
- Prefer dynamic imports for heavy modules that are only needed in selected code paths, especially in startup-sensitive entrypoints. Destructure dynamic import bindings near the top of the narrowest scope that needs them so they read like normal imports. Avoid inline chains such as `await import("./module").then((mod) => mod.value())` or `(await import("./module")).value()`. Keep branch-specific imports inside the branch that needs them to preserve lazy loading.

### Variables

Prefer `const` over `let`. Use ternaries or early returns instead of reassignment.

```ts
// Good
const foo = condition ? 1 : 2

// Bad
let foo
if (condition) foo = 1
else foo = 2
```

### Control Flow

Avoid `else` statements. Prefer early returns.

```ts
// Good
function foo() {
  if (condition) return 1
  return 2
}

// Bad
function foo() {
  if (condition) return 1
  else return 2
}
```

### Complex Logic

When a function has several validation branches or supporting details, make the main function read as the happy path and move supporting details into small helpers below it.

```ts
// Good
export function loadThing(input: unknown) {
  const config = requireConfig(input)
  const metadata = readMetadata(input)
  return createThing({ config, metadata })
}

function requireConfig(input: unknown) {
  ...
}
```

- Keep helpers close to the code they support, below the main export when that improves readability.
- Do not over-abstract simple expressions into many single-use helpers; extract only when it names a real concept like `requireConfig` or `readMetadata`.
- Do not return `Effect` from helpers unless they actually perform effectful work. Synchronous parsing, validation, and option building should stay synchronous.
- Prefer Effect schema helpers such as `Schema.UnknownFromJsonString` and `Schema.decodeUnknownOption` over manual `JSON.parse` wrapped in `Effect.try` when parsing untrusted JSON strings.
- Add comments for non-obvious constraints and surprising behavior, not for obvious assignments or control flow.

### Schema Definitions (Drizzle)

Use snake_case for field names so column names don't need to be redefined as strings.

```ts
// Good
const table = sqliteTable("session", {
  id: text().primaryKey(),
  project_id: text().notNull(),
  created_at: integer().notNull(),
})

// Bad
const table = sqliteTable("session", {
  id: text("id").primaryKey(),
  projectID: text("project_id").notNull(),
  createdAt: integer("created_at").notNull(),
})
```

## Testing

- Avoid mocks as much as possible
- Test actual implementation, do not duplicate logic into tests
- Tests cannot run from repo root (guard: `do-not-run-tests-from-root`); run from package dirs like `packages/opencode`.

## Type Checking

- Always run `bun typecheck` from package directories (e.g., `packages/opencode`), never `tsc` directly.

## Completed wiring notes (2026-12-25)

- **Recommendation intake**: `WorkflowRunner.submitRecommendation` (validated by
  `orchestration/recommendations.ts`) is wired to `argus recommend` and TUI `/recommend`
  (`commands/recommend.ts`). Accepted work is persisted PENDING and admitted by
  `admitDynamicTasks` on the next run/resume.
- **Reconciliation**: `recordReconciliation` (`orchestration/runtime.ts`) is wired to
  `argus reconcile` and TUI `/reconcile` (`commands/reconcile.ts`).
- **Collaboration tools**: the 15 names in `agent/collaboration/tools.py` are advertised over MCP
  `tools/list` via `collaboration_tool_definitions()` + `mcp_server.get_tools()` and excluded from
  planner-vs-MCP drift by their `collaboration` capability. Blitz's `_collaboration_block` lists
  all 15.
- **SPEC free-form learning**: `argus-intelligence` (`run_intel_brief.py`) now pairs local
  findings with their persisted `verification_results` rows and calls
  `record_investigation_outcomes` (`spec_learning` in the brief) before recall, so free-form
  sessions write verified experiences automatically (the learner still requires canonical proof).
  Supervision `replan_decisions` rows are adapted by
  `investigation_learning.replan_decisions_to_events` and learned as diagnostics too; accepted
  decisions are marked with an `investigation.replan.learned` supervision event so later briefs
  skip them. A replan created during the brief is learned in the same brief.
- **Offensive investigation engine wiring (PR #107)**: React offensive actions tag their
  `AgentResult` and findings with `objective_id`/`strategy_id`/`step_id`; normalization and
  verification promotion preserve the linkage, the orchestrator hydrates engine verification
  payloads from promoted evidence, and `run_reporting` loads persisted findings before calling
  `_notify_offensive_report`. The free-form brief exposes persisted offensive objectives,
  hypotheses and strategies (`offensive_investigation`) and seeds todos from them. `_get_applied`
  only treats `status='applied'` migrations as done, so failed migrations retry.

## Command surfaces (2026-12-27)

- ONE CLI registry: `ARGUS_CLI_COMMANDS` in `src/argus/cli.ts`. Both
  `src/index.ts` (OpenCode entry) and `src/argus/index.ts` register that list;
  `src/argus/main.ts` is a thin re-export of `./index` so it cannot drift.
  `assertCommandRegistryParity()` (`src/argus/commands/registry-check.ts`) runs
  at startup in dev builds and checks every exported `Argus*Command` is
  registered, every registered command has a handler, and TUI slashes are unique.
- `/spec` IS a top-level CLI command: `argus spec` (`ArgusSpecCommand`,
  `src/argus/cli.ts`). It is also a TUI slash command; the earlier claim that it
  was "NOT a top-level CLI command" was wrong.
- TUI-only commands (no top-level CLI equivalent): `/history`, `/repairs`,
  `/stop`, `/status`, `/workspace`, `/open`, `/help`. `argus --help` lists this
  split in its epilogue.
- Plain text typed at the TUI prompt is classified by
  `src/argus/intent-classifier.ts::classify()`. An assessment-shaped request
  shows an explicit confirm dialog before any assessment run starts; the chat
  path is unchanged when the user declines.
