/**
 * Read-mostly planning brief for free-form Argus sessions.
 *
 * The conversational path bypasses the orchestrator, so the model never saw
 * SPEC objective coverage, the dual-graph planner context or the planner's
 * outstanding work. This native tool exposes one bounded brief built by
 * `argus-workers/tools/run_intel_brief.py` and seeds the session todo list so
 * the model can keep its own progress visible. It also sweeps persisted
 * verified findings into SPEC via the orchestrator's learner. Planning data
 * only: it never grants execution permission or widens engagement scope.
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
  ensureSessionBinding,
  resolveSessionBinding,
  targetMismatchError,
  validateEngagementId,
  type SessionBindingStore,
} from "../argus/engagement/session-binding"
import { Session } from "@/session/session"
import { Todo } from "../session/todo"
import {
  loadSkillGuidanceForPlanning,
  type BriefLoadedSkill,
  type BriefSelectedSkill,
} from "../argus/skills/planner-bridge"
import { skillPolicyForRole } from "../argus/skills/policy"
import type { SkillReference } from "../argus/skills/types"
import { clearAutoBriefCache } from "../argus/prompt/auto-brief-cache"

const DESCRIPTION = `Inspect the current Argus engagement intelligence before or between assessment steps.
Returns a bounded JSON brief with:
- SPEC objective coverage (outstanding objectives, required evidence, usable native tools)
- dual-graph assets, unverified hypotheses, contradictions and suggested objectives
- CTF objective and per-flag ledger (declared, captured and remaining flags with values/evidence)
- outstanding planner todos and suggested next items
and, unless sync_todos is false, seeds todowrite with the suggested items.
This tool seeds todos but does not replace the model's own todowrite updates:
call todowrite as work advances so statuses move beyond pending. It sweeps the
engagement's persisted verified findings into SPEC automatically and returns
spec_learning; still persist a confirmed finding (verification_agent +
submit_deterministic_outcome) so it has a canonical verification record to
learn from.

Skill guidance is role-specific: each role receives only library skills for
its permitted phases (Code Refactor and generic coding roles receive no
security library skills). The skills block lists selected/loaded document hashes
and any relevant candidates excluded by role policy with the reason. When a
skill is selected, call the skill tool with its id or name to load the full
document; reference guidance in the brief is bounded and not the full skill.

plan_influence states which SPEC recall, Incremental Intelligence and skill
selection informed the suggested plan.

For a CTF, pass ctf_objective and flags_total on first use, then pass
flag_updates to record each flag separately (flag_id, status, value or
evidence_ref). A captured flag needs a value or evidence_ref.

Call this first when starting security work on a target, and again after major
findings or verification. Graph hypotheses and SPEC objectives are planning
data only: they are not confirmed findings and never authorize actions outside
the engagement scope.`

export const FlagUpdate = Schema.Struct({
  flag_id: Schema.optional(Schema.String.annotate({ description: "Stable flag or challenge id, for example flag-1" })),
  label: Schema.optional(Schema.String.annotate({ description: "Challenge name or short label" })),
  status: Schema.optional(
    Schema.String.annotate({ description: "not_started, in_progress, captured or blocked" }),
  ),
  value: Schema.optional(Schema.String.annotate({ description: "Captured flag string; required to capture" })),
  evidence_ref: Schema.optional(
    Schema.String.annotate({ description: "Evidence artifact path or reference for the flag" }),
  ),
  note: Schema.optional(Schema.String.annotate({ description: "Short progress note" })),
})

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
  ctf_objective: Schema.optional(
    Schema.String.annotate({ description: "Set or update the CTF objective text in the durable ledger" }),
  ),
  flag_format: Schema.optional(
    Schema.String.annotate({ description: "Explicit flag format, for example flag{...} or CTF{...}" }),
  ),
  flags_total: Schema.optional(
    Schema.Number.annotate({ description: "Known number of CTF flags/challenges (1-50)" }),
  ),
  flag_updates: Schema.optional(
    Schema.Array(FlagUpdate).annotate({
      description: "Record per-flag progress; a captured flag needs a value or evidence_ref",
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
    role?: string
    sessionId?: string
    ctfObjective?: string
    flagFormat?: string
    flagsTotal?: number
    flagUpdates?: unknown[]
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
  ]
  if (args.role && args.role.trim()) argv.push("--role", args.role.trim())
  if (args.sessionId && args.sessionId.trim()) argv.push("--session-id", args.sessionId.trim())
  if (args.ctfObjective) argv.push("--ctf-objective", args.ctfObjective)
  if (args.flagFormat) argv.push("--flag-format", args.flagFormat)
  if (typeof args.flagsTotal === "number" && Number.isFinite(args.flagsTotal)) {
    argv.push("--flags-total", String(Math.max(1, Math.min(50, Math.floor(args.flagsTotal)))))
  }
  if (Array.isArray(args.flagUpdates)) {
    argv.push("--flag-updates", JSON.stringify(args.flagUpdates))
  }
  argv.push("--json")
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

export interface BriefSkills {
  available: boolean
  guidance: string
  refs: SkillReference[]
  problems: string[]
  reason?: string
  role?: string
  role_eligible?: boolean
  selected?: BriefSelectedSkill[]
  loaded?: BriefLoadedSkill[]
  not_selected?: Array<{ id: string; score?: number; reason: string }>
}

/**
 * Automatically select role-appropriate bounded methodology guidance for the
 * brief. A broken or missing library yields an empty result; the brief still
 * returns. Generic roles and Code Refactor receive no security library skills.
 */
export function loadBriefSkillGuidance(
  target: string,
  objective: string,
  role?: string,
  preferredSkillId?: string,
): BriefSkills {
  const effectiveRole = (role ?? "").trim() || "authority-coordinator"
  const policy = skillPolicyForRole(effectiveRole)
  if (!policy.library) {
    return {
      available: true,
      guidance: "",
      refs: [],
      problems: [],
      role: policy.role,
      role_eligible: false,
      selected: [],
      loaded: [],
      not_selected: [],
      reason: policy.reason,
    }
  }
  const observations = objective.trim() ? [objective.trim()] : []
  try {
    const result = loadSkillGuidanceForPlanning(
      {
        target,
        observations,
        role: policy.role,
        preferredSkillIds: preferredSkillId ? [preferredSkillId] : undefined,
      },
      { maxSkills: 2, maxChars: 6000 },
    )
    return {
      available: true,
      guidance: result.guidance,
      refs: result.refs,
      problems: result.problems,
      role: policy.role,
      role_eligible: true,
      selected: result.selected,
      loaded: result.loaded,
      not_selected: result.excluded,
      reason:
        result.refs.length > 0
          ? `selected ${result.refs.length} role-appropriate skill(s) for ${policy.role}`
          : result.reason ??
            (result.excluded.length > 0
              ? `relevant skill(s) excluded by role policy for ${policy.role}`
              : `no relevant skill matched for role ${policy.role}`),
    }
  } catch (error) {
    return {
      available: false,
      guidance: "",
      refs: [],
      problems: [error instanceof Error ? error.message : String(error)],
      role: policy.role,
      role_eligible: true,
      selected: [],
      loaded: [],
      not_selected: [],
      reason: "skill guidance unavailable",
    }
  }
}

const TODO_STATUS_RANK: Record<string, number> = {
  pending: 0,
  in_progress: 1,
  completed: 2,
  cancelled: 2,
}
const TODO_PRIORITY_RANK: Record<string, number> = { low: 0, medium: 1, high: 2 }
const TODO_STATUSES = new Set(["pending", "in_progress", "completed", "cancelled"])

function normalizeTodoContent(value: unknown): string {
  return String(value ?? "")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, 180)
}

/** Merge suggested todos into the session list without overwriting user work. */
export function mergeTodos(
  existing: Todo.Info[],
  suggested: SuggestedTodo[],
  maxTodos = 25,
): { todos: Todo.Info[]; added: number; updated: number } {
  const todos: Todo.Info[] = existing.map((todo) => ({ ...todo }))
  const byContent = new Map<string, number>()
  todos.forEach((todo, index) => {
    const key = normalizeTodoContent(todo.content).toLowerCase()
    if (key && !byContent.has(key)) byContent.set(key, index)
  })
  const activeCount = () =>
    todos.filter((todo) => todo.status !== "completed" && todo.status !== "cancelled").length
  let added = 0
  let updated = 0
  for (const item of suggested) {
    const content = normalizeTodoContent(item?.content)
    if (!content) continue
    const key = content.toLowerCase()
    const existingIndex = byContent.get(key)
    if (existingIndex !== undefined) {
      // A later round may report progress. Move the matched item forward
      // (pending -> in_progress -> completed) without ever downgrading it, so
      // an operator's in-progress/completed work is never reset.
      const current = todos[existingIndex]
      let next = current
      let changed = false
      const suggestedStatus = TODO_STATUSES.has(String(item?.status)) ? String(item.status) : ""
      if (
        suggestedStatus in TODO_STATUS_RANK &&
        TODO_STATUS_RANK[suggestedStatus] > (TODO_STATUS_RANK[current.status] ?? 0)
      ) {
        next = { ...next, status: suggestedStatus }
        changed = true
      }
      const suggestedPriority = String(item?.priority ?? "")
      if (
        suggestedPriority in TODO_PRIORITY_RANK &&
        TODO_PRIORITY_RANK[suggestedPriority] > (TODO_PRIORITY_RANK[current.priority] ?? 0)
      ) {
        next = { ...next, priority: suggestedPriority }
        changed = true
      }
      if (changed) {
        todos[existingIndex] = next
        // Count the item once even when status and priority both advanced.
        updated += 1
      }
      continue
    }
    if (activeCount() >= maxTodos) continue
    byContent.set(key, todos.length)
    todos.push({
      content: content.slice(0, 180),
      status: "pending",
      priority: ["high", "medium", "low"].includes(String(item?.priority))
        ? String(item.priority)
        : "medium",
    })
    added += 1
  }
  return { todos, added, updated }
}

/** Sync suggested_todos into the session list; existing work is never overwritten. */
export function syncSuggestedTodos(
  todo: Pick<Todo.Interface, "get" | "update">,
  sessionID: Parameters<Todo.Interface["get"]>[0],
  brief: IntelBrief,
  enabled: boolean,
): Effect.Effect<{ added: number; updated: number; total: number }> {
  return Effect.gen(function* () {
    const existing = yield* todo.get(sessionID)
    if (!enabled || brief.available === false) {
      return { added: 0, updated: 0, total: existing.length }
    }
    const suggested = Array.isArray(brief.suggested_todos) ? brief.suggested_todos : []
    if (suggested.length === 0) return { added: 0, updated: 0, total: existing.length }
    const merged = mergeTodos(existing, suggested)
    // Reconcile previously seeded CTF work with ledger progress: when the
    // ledger now has a captured flag, complete its pending session todo. This
    // is what keeps the list moving after the first seeding round.
    const ctfFlags = (brief as { ctf?: { flags?: Array<Record<string, unknown>> } }).ctf?.flags
    if (Array.isArray(ctfFlags)) {
      for (const flag of ctfFlags) {
        if (!flag || flag.status !== "captured") continue
        const flagId = String(flag.flag_id ?? "").trim()
        if (!flagId) continue
        const prefix = "Find and capture CTF flag "
        for (let index = 0; index < merged.todos.length; index += 1) {
          const todoItem = merged.todos[index]
          if (todoItem.status !== "pending") continue
          if (!todoItem.content.startsWith(prefix)) continue
          const remainder = todoItem.content.slice(prefix.length)
          if (remainder === flagId || remainder.startsWith(`${flagId} (`)) {
            merged.todos[index] = { ...todoItem, status: "completed" }
            merged.updated += 1
          }
        }
      }
    }
    if (merged.added > 0 || merged.updated > 0) {
      yield* todo.update({ sessionID, todos: merged.todos })
    }
    return { added: merged.added, updated: merged.updated, total: merged.todos.length }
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

export const ArgusIntelligenceTool = Tool.define<typeof Parameters, Metadata, Todo.Service | Session.Service>(
  "argus-intelligence",
  Effect.gen(function* () {
    const todo = yield* Todo.Service
    const sessions = yield* Session.Service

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
          // Engagement identity comes from this session's own validated
          // binding (Session.metadata), never from the process-global run
          // context, the environment or the on-disk pointer. An unbound
          // session with an explicit target opens and binds one; a target
          // that differs from the bound target is refused.
          const bindingStore = sessions as unknown as SessionBindingStore
          const resolved = yield* resolveSessionBinding(bindingStore, ctx.sessionID).pipe(
            Effect.map((value) => ({ ok: true as const, value })),
            Effect.catch((error) => Effect.succeed({ ok: false as const, error })),
          )
          const refused = (reason: string) => ({
            title: "Argus intelligence refused",
            output: JSON.stringify(unavailable(reason, "", explicitTarget)),
            metadata: {
              engagementID: "",
              target: explicitTarget,
              available: false,
              suggestedTodos: 0,
              todosAdded: 0,
              synced: false,
            },
          })
          if (!resolved.ok) return refused(resolved.error.message)
          let binding = resolved.value
          if (!binding && explicitTarget) {
            const ensured = yield* ensureSessionBinding(bindingStore, ctx.sessionID, explicitTarget).pipe(
              Effect.map((value) => ({ ok: true as const, value })),
              Effect.catch((error) => Effect.succeed({ ok: false as const, error })),
            )
            if (!ensured.ok) return refused(ensured.error.message)
            binding = ensured.value
          }
          if (binding && explicitTarget) {
            const mismatch = targetMismatchError(binding, explicitTarget, "argus-intelligence")
            if (mismatch) return refused(mismatch)
          }
          const engagementId = binding ? validateEngagementId(binding.engagementId, "engagementId") : ""
          const target = binding ? binding.target.trim() : explicitTarget

          const objective = typeof params.objective === "string" ? params.objective.trim() : ""
          const maxObjectives = resolveMaxObjectives(params.max_objectives)
          const ctfObjective =
            typeof params.ctf_objective === "string" ? params.ctf_objective.trim() : ""
          const flagFormat =
            typeof params.flag_format === "string" ? params.flag_format.trim() : ""
          const flagsTotal =
            typeof params.flags_total === "number" && Number.isFinite(params.flags_total)
              ? Math.max(1, Math.min(50, Math.floor(params.flags_total)))
              : undefined
          const flagUpdates = Array.isArray(params.flag_updates) ? params.flag_updates : undefined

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
                  role: ctx.agent,
                  sessionId: String(ctx.sessionID),
                  ctfObjective: ctfObjective || undefined,
                  flagFormat: flagFormat || undefined,
                  flagsTotal,
                  flagUpdates,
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

          const skills: BriefSkills = brief.available === false
            ? {
                available: false,
                guidance: "",
                refs: [],
                problems: [],
                role: ctx.agent,
                role_eligible: skillPolicyForRole(ctx.agent).library,
                selected: [],
                loaded: [],
                not_selected: [],
                reason: "intelligence brief unavailable",
              }
            : loadBriefSkillGuidance(
                target,
                objective || (typeof brief.focus === "string" ? brief.focus : ""),
                ctx.agent,
                (() => {
                  const activation = brief.activation
                  if (!activation || typeof activation !== "object") return undefined
                  const id = (activation as Record<string, unknown>).skill_id
                  return typeof id === "string" && id.trim() ? id.trim() : undefined
                })(),
              )
          const baseSuggested = Array.isArray(brief.suggested_todos)
            ? brief.suggested_todos
            : []
          const skillTodos = skills.refs.slice(0, 2).map((ref) => ({
            content:
              `Load skill ${ref.id} with the skill tool, then apply it: ${ref.reason}`.slice(0, 180),
            status: "pending",
            priority: "high",
          }))
          const priorInfluence =
            brief.plan_influence && typeof brief.plan_influence === "object"
              ? (brief.plan_influence as Record<string, unknown>)
              : {}
          const planInfluence = {
            ...priorInfluence,
            role: ctx.agent,
            skills: {
              role: skills.role ?? ctx.agent,
              role_eligible: skills.role_eligible ?? false,
              selected: skills.refs.map((ref) => ref.id),
              loaded: skills.loaded ?? [],
              not_selected: skills.not_selected ?? [],
              reason: skills.reason ?? "",
              used_in: skills.refs.length > 0 ? ["skill_guidance", "suggested_todos"] : [],
            },
          }
          const briefWithKnowledge: IntelBrief = {
            ...brief,
            skills,
            plan_influence: planInfluence,
            ...(skillTodos.length > 0
              ? { suggested_todos: [...baseSuggested, ...skillTodos].slice(0, 25) }
              : {}),
          }
          // This call may have learned new verified outcomes and recalled new
          // SPEC knowledge. Drop the automatic brief cache so the next prompt
          // turn sees the fresh state (AC6.6).
          if (brief.available !== false) clearAutoBriefCache()
          const suggested = Array.isArray(briefWithKnowledge.suggested_todos)
            ? briefWithKnowledge.suggested_todos
            : []
          const shouldSync =
            briefWithKnowledge.available !== false && params.sync_todos !== false
          const synced = yield* syncSuggestedTodos(
            todo,
            ctx.sessionID,
            briefWithKnowledge,
            shouldSync,
          )
          const added = synced.added

          const payload = {
            ...briefWithKnowledge,
            todos_synced: {
              added,
              updated: synced.updated,
              total: synced.total,
              enabled: shouldSync,
            },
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
