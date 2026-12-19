/**
 * Read-mostly planning brief for free-form Argus sessions.
 *
 * The conversational path bypasses the orchestrator, so the model never saw
 * SPEC objective coverage, the dual-graph planner context or the planner's
 * outstanding work. This native tool exposes one bounded brief built by
 * `argus-workers/tools/run_intel_brief.py` and seeds the session todo list so
 * the model can keep its own progress visible. Planning data only: it never
 * grants execution permission or widens engagement scope.
 */
import { execFile } from "child_process"
import { existsSync } from "fs"
import { homedir } from "os"
import { delimiter, join } from "path"
import { Effect, Schema } from "effect"
import * as Tool from "./tool"
import { isSensitiveEnvName, redactSensitiveEnvValues } from "./argus-tools"
import { PROJECT_ROOT } from "../argus/shared/path"
import {
  currentRunContext,
  engagementForRun,
  resetRunEngagement,
} from "../argus/engagement/run-context"
import { Todo } from "../session/todo"

const DESCRIPTION = `Inspect the current Argus engagement intelligence before or between assessment steps.
Returns a bounded JSON brief with:
- SPEC objective coverage (outstanding objectives, required evidence, usable native tools)
- dual-graph assets, unverified hypotheses, contradictions and suggested objectives
- outstanding planner todos and suggested next items
and, unless sync_todos is false, seeds todowrite with the suggested items.

Call this first when starting security work on a target, and again after major
findings or verification. Graph hypotheses and SPEC objectives are planning
data only: they are not confirmed findings and never authorize actions outside
the engagement scope.`

export const Parameters = Schema.Struct({
  target: Schema.optional(
    Schema.String.annotate({
      description: "Target URL or host in engagement scope; defaults to the current run target",
    }),
  ),
  objective: Schema.optional(
    Schema.String.annotate({ description: "The user's current objective or focus, if any" }),
  ),
  max_objectives: Schema.optional(
    Schema.Number.annotate({ description: "Maximum outstanding SPEC objectives to return (1-10, default 5)" }),
  ),
  sync_todos: Schema.optional(
    Schema.Boolean.annotate({
      description: "Seed the session todo list with suggested_todos (default true)",
    }),
  ),
})

export interface SuggestedTodo {
  content: string
  status: string
  priority: string
}

export interface IntelBrief {
  available: boolean
  engagement_id?: string
  target?: string
  reason?: string
  suggested_todos?: SuggestedTodo[]
  [key: string]: unknown
}

type Metadata = {
  engagementID: string
  target: string
  available: boolean
  suggestedTodos: number
  todosAdded: number
  synced: boolean
}

const INTELLIGENCE_ENV_VARS = [
  "PATH",
  "HOME",
  "USER",
  "LOGNAME",
  "SHELL",
  "TMPDIR",
  "TMP",
  "TEMP",
  "LANG",
  "LANGUAGE",
  "LC_ALL",
  "LC_CTYPE",
  "LC_MESSAGES",
  "TZ",
  "XDG_CONFIG_HOME",
  "XDG_DATA_HOME",
  "DATABASE_URL",
  "PGHOST",
  "PGPORT",
  "PGUSER",
  "PGPASSWORD",
  "PGDATABASE",
  "PGSSLMODE",
] as const

function workersDir(): string {
  return join(PROJECT_ROOT, "argus-workers")
}

/**
 * The environment for the helper. It keeps engagement/DB/local-store settings
 * and process plumbing, drops credential-looking ARGUS_* values, and puts the
 * repo venv ahead of the inherited PATH so `python3` resolves to the worker
 * interpreter that has Argus's dependencies.
 */
export function buildIntelligenceEnv(
  parentEnv: NodeJS.ProcessEnv = process.env,
  workers: string = workersDir(),
): Record<string, string> {
  const env: Record<string, string> = {}
  for (const name of INTELLIGENCE_ENV_VARS) {
    const value = parentEnv[name]
    if (value !== undefined && value !== "") env[name] = value
  }
  for (const [name, value] of Object.entries(parentEnv)) {
    if (!value || !name.startsWith("ARGUS_")) continue
    if (isSensitiveEnvName(name)) continue
    env[name] = value
  }
  const dirs = [
    join(workers, "venv", "bin"),
    join(workers, ".venv", "bin"),
    join(homedir(), "go", "bin"),
    join(homedir(), ".local", "bin"),
    "/opt/homebrew/bin",
    "/usr/local/bin",
  ]
  const seen = new Set<string>()
  const path: string[] = []
  const extra = (parentEnv.ARGUS_EXTRA_PATH ?? "").trim()
  if (extra) path.push(...extra.split(delimiter).filter(Boolean))
  for (const dir of [...dirs, ...(parentEnv.PATH ?? env.PATH ?? "").split(delimiter)]) {
    if (!dir || seen.has(dir)) continue
    seen.add(dir)
    path.push(dir)
  }
  env.PATH = path.join(delimiter)
  return env
}

export function resolveIntelligencePython(
  env: Record<string, string> = buildIntelligenceEnv(),
  workers: string = workersDir(),
): string {
  const configured = (env.ARGUS_PYTHON ?? "").trim()
  if (configured) return configured
  for (const candidate of [
    join(workers, "venv", "bin", "python3"),
    join(workers, "venv", "bin", "python"),
    join(workers, ".venv", "bin", "python3"),
    join(workers, ".venv", "bin", "python"),
  ]) {
    if (existsSync(candidate)) return candidate
  }
  return "python3"
}

export function runIntelligenceBrief(
  args: {
    engagementId: string
    target: string
    objective: string
    maxObjectives: number
  },
  options?: { env?: Record<string, string>; workers?: string },
): Promise<IntelBrief> {
  const workers = options?.workers ?? workersDir()
  const env = options?.env ?? buildIntelligenceEnv(process.env, workers)
  const script = join(workers, "tools", "run_intel_brief.py")
  const argv = [
    script,
    "--engagement-id",
    args.engagementId,
    "--target",
    args.target,
    "--objective",
    args.objective,
    "--max-objectives",
    String(args.maxObjectives),
    "--json",
  ]
  return new Promise((resolve, reject) => {
    const child = execFile(
      resolveIntelligencePython(env, workers),
      argv,
      {
        cwd: workers,
        encoding: "utf-8",
        timeout: 30_000,
        maxBuffer: 4 * 1024 * 1024,
        env,
      },
      (error, stdout, stderr) => {
        const out = typeof stdout === "string" ? stdout : String(stdout ?? "")
        try {
          const parsed = JSON.parse(out.trim()) as IntelBrief
          if (parsed && typeof parsed === "object") {
            resolve(parsed)
            return
          }
        } catch {
          // fall through to the error below
        }
        const detail = redactSensitiveEnvValues(
          [
            error ? error.message : "intelligence brief produced no JSON",
            typeof stderr === "string" && stderr.trim() ? stderr.trim() : "",
          ]
            .filter(Boolean)
            .join("\n"),
          process.env,
        )
        reject(new Error(detail))
      },
    )
    child.stdin?.end()
  })
}

/** Merge suggested todos into the session list without overwriting user work. */
export function mergeTodos(
  existing: Todo.Info[],
  suggested: SuggestedTodo[],
  maxTodos = 25,
): { todos: Todo.Info[]; added: number } {
  const seen = new Set(existing.map((todo) => todo.content.trim().toLowerCase()))
  const todos: Todo.Info[] = [...existing]
  let added = 0
  for (const item of suggested) {
    if (todos.length >= maxTodos) break
    const content = String(item?.content ?? "")
      .replace(/\s+/g, " ")
      .trim()
    if (!content) continue
    const key = content.toLowerCase()
    if (seen.has(key)) continue
    seen.add(key)
    todos.push({
      content: content.slice(0, 180),
      status: "pending",
      priority: ["high", "medium", "low"].includes(String(item?.priority))
        ? String(item.priority)
        : "medium",
    })
    added += 1
  }
  return { todos, added }
}

/** Sync suggested_todos into the session list; existing work is never overwritten. */
export function syncSuggestedTodos(
  todo: Pick<Todo.Interface, "get" | "update">,
  sessionID: Parameters<Todo.Interface["get"]>[0],
  brief: IntelBrief,
  enabled: boolean,
): Effect.Effect<{ added: number; total: number }> {
  return Effect.gen(function* () {
    if (!enabled || brief.available === false) return { added: 0, total: 0 }
    const suggested = Array.isArray(brief.suggested_todos) ? brief.suggested_todos : []
    const existing = yield* todo.get(sessionID)
    if (suggested.length === 0) return { added: 0, total: existing.length }
    const merged = mergeTodos(existing, suggested)
    if (merged.added > 0) {
      yield* todo.update({ sessionID, todos: merged.todos })
    }
    return { added: merged.added, total: merged.todos.length }
  })
}

export function resolveMaxObjectives(value: unknown): number {
  if (value === undefined || value === null) return 5
  const numeric = Number(value)
  if (!Number.isFinite(numeric)) return 5
  return Math.max(1, Math.min(10, Math.floor(numeric)))
}

export interface IntelligenceScope {
  target: string
  engagementId: string
  reopen: boolean
}

/**
 * Resolve the target/engagement pair without pairing a different explicit
 * target with the currently open run engagement's SPEC and graph state.
 */
export function resolveIntelligenceScope(
  explicitTarget: string,
  context: { target: string; engagementId: string } | undefined,
): IntelligenceScope {
  const explicit = explicitTarget.trim()
  const contextTarget = (context?.target ?? "").trim()
  const contextEngagement = (context?.engagementId ?? "").trim()
  if (!explicit) {
    return { target: contextTarget, engagementId: contextEngagement, reopen: false }
  }
  if (contextTarget && explicit === contextTarget) {
    return {
      target: explicit,
      engagementId: contextEngagement,
      reopen: !contextEngagement,
    }
  }
  if (contextTarget && explicit !== contextTarget) {
    return { target: explicit, engagementId: "", reopen: true }
  }
  return {
    target: explicit,
    engagementId: contextEngagement,
    reopen: !contextEngagement,
  }
}

function unavailable(reason: string, engagementID = "", target = ""): IntelBrief {
  return { available: false, reason, engagement_id: engagementID, target }
}

export const ArgusIntelligenceTool = Tool.define<typeof Parameters, Metadata, Todo.Service>(
  "argus-intelligence",
  Effect.gen(function* () {
    const todo = yield* Todo.Service

    return {
      description: DESCRIPTION,
      parameters: Parameters,
      execute: (params: Schema.Schema.Type<typeof Parameters>, ctx: Tool.Context<Metadata>) =>
        Effect.gen(function* () {
          yield* ctx.ask({
            permission: "argus-intelligence",
            patterns: ["*"],
            always: ["*"],
            metadata: {},
          })

          const explicitTarget =
            typeof params.target === "string" ? params.target.trim() : ""
          const context = currentRunContext()
          const scope = resolveIntelligenceScope(explicitTarget, context)
          const target = scope.target
          let engagementId = scope.engagementId
          if (scope.reopen) {
            const targetChanged = Boolean(
              explicitTarget && context?.target && explicitTarget !== context.target,
            )
            if (targetChanged) resetRunEngagement()
            const opened = engagementForRun(target)
            if (opened) {
              // resetRunEngagement cleared the prior run binding, so a new
              // engagement is opened unless ARGUS_ENGAGEMENT_ID pins one —
              // and an operator pin always wins, even for another target.
              engagementId = opened
            } else if (targetChanged) {
              engagementId = ""
            }
          }

          const objective = typeof params.objective === "string" ? params.objective.trim() : ""
          const maxObjectives = resolveMaxObjectives(params.max_objectives)

          let brief: IntelBrief
          if (!engagementId) {
            brief = unavailable(
              target
                ? "could not open an engagement for this target"
                : "argus-intelligence needs a target on the first call (pass target)",
              "",
              target,
            )
          } else {
            try {
              brief = yield* Effect.promise(() =>
                runIntelligenceBrief({
                  engagementId,
                  target,
                  objective,
                  maxObjectives,
                }),
              )
            } catch (error) {
              brief = unavailable(
                error instanceof Error ? error.message : String(error),
                engagementId,
                target,
              )
            }
          }

          const suggested = Array.isArray(brief.suggested_todos)
            ? brief.suggested_todos
            : []
          const shouldSync = brief.available !== false && params.sync_todos !== false
          const synced = yield* syncSuggestedTodos(
            todo,
            ctx.sessionID,
            brief,
            shouldSync,
          )
          const added = synced.added

          const payload = {
            ...brief,
            todos_synced: { added, total: synced.total, enabled: shouldSync },
          }
          return {
            title:
              brief.available === false
                ? "Argus intelligence unavailable"
                : `Argus intelligence — ${engagementId}`,
            output: JSON.stringify(payload, null, 2),
            metadata: {
              engagementID: engagementId,
              target: typeof brief.target === "string" ? brief.target : target,
              available: brief.available !== false,
              suggestedTodos: suggested.length,
              todosAdded: added,
              synced: added > 0,
            },
          }
        }),
    } satisfies Tool.DefWithoutID<typeof Parameters, Metadata>
  }),
)
