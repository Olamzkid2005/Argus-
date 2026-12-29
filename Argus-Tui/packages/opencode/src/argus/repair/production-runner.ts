/**
 * Milestone 5 — production repair runner (review finding 2).
 *
 * The real Code Refactor and Verifier turns, each in its own isolated OpenCode
 * instance bound to the repair worktree (or the detached candidate checkout for
 * the verifier), with the `argus.repair` metadata that subjects them to the
 * runtime boundary. Registered at startup via `installProductionRepairRunner()`
 * so `reportInternalFailure` can launch a real repair, not a mock.
 */
import { Effect, Exit } from "effect"
import { homedir } from "node:os"
import { existsSync, readFileSync } from "node:fs"
import path from "node:path"
import { parse as parseJsonc } from "jsonc-parser"
import { PROJECT_ROOT } from "../shared/path"
import { AppRuntime } from "../../effect/app-runtime"
import { InstanceStore } from "../../project/instance-store"
import { Session } from "../../session/session"
import { SessionPrompt } from "../../session/prompt"
import { REPAIR_METADATA_KEY, type RepairBinding } from "./boundary"
import { setRepairRunner, inFlightRepairs } from "./autonomous"
import type { OrchestrationDeps } from "./orchestrate"
import type { CodeRefactorHandover, VerifierReport, RepairVerdict } from "./workflow"

/** Observable stage boundaries for a real repair/verifier turn. */
export type RepairTurnPhase = "repair" | "verify"

export interface RepairTurnEvent {
  phase: RepairTurnPhase
  status: "started" | "completed" | "failed"
  sessionID?: string
  /** Full final assistant text, when the turn completed. */
  text?: string
  verdict?: RepairVerdict
  error?: string
}

export type RepairRunObserver = (event: RepairTurnEvent) => void

function notify(observer: RepairRunObserver | undefined, event: RepairTurnEvent): void {
  if (!observer) return
  try {
    observer(event)
  } catch {
    // An observer is diagnostic only and must never change repair execution.
  }
}

/** Parse a provider/model string. */
function parseModelString(value: unknown): { providerID: string; modelID: string } | undefined {
  if (typeof value !== "string" || !value.includes("/")) return undefined
  const slash = value.indexOf("/")
  const providerID = value.slice(0, slash).trim()
  const modelID = value.slice(slash + 1).trim()
  return providerID && modelID ? { providerID, modelID } : undefined
}

/**
 * A model the runtime can actually call. Checked in order: explicit repair
 * override, the project config (cwd and the repository root), then the user
 * config. Previously only the user config was read, so a clean project config
 * could not drive repair.
 */
export function resolveRepairModel(input: {
  env?: Record<string, string | undefined>
  cwd?: string
  projectRoot?: string
  home?: string
} = {}): { providerID: string; modelID: string } | undefined {
  const env = input.env ?? process.env
  const fromEnv = parseModelString(env.ARGUS_REPAIR_MODEL ?? env.OPENCODE_MODEL)
  if (fromEnv) return fromEnv
  const cwd = input.cwd ?? process.cwd()
  const projectRoot = input.projectRoot ?? PROJECT_ROOT
  const home = input.home ?? homedir()
  const candidates = [
    path.join(cwd, "opencode.json"),
    path.join(cwd, "opencode.jsonc"),
    path.join(projectRoot, "opencode.json"),
    path.join(projectRoot, "opencode.jsonc"),
    path.join(projectRoot, ".opencode", "opencode.json"),
    path.join(home, ".config", "opencode", "opencode.json"),
    path.join(home, ".config", "opencode", "opencode.jsonc"),
  ]
  for (const cfgPath of candidates) {
    try {
      if (!existsSync(cfgPath)) continue
      const parsed = parseJsonc(readFileSync(cfgPath, "utf-8")) as { model?: unknown } | undefined
      const model = parseModelString(parsed?.model)
      if (model) return model
    } catch {
      // try the next config
    }
  }
  return undefined
}

async function resolveModel(): Promise<{ providerID: string; modelID: string } | undefined> {
  return resolveRepairModel()
}

/**
 * Run one real agent turn in an instance bound to `directory`, carrying the
 * repair binding as the session metadata. Returns the last assistant text.
 */
async function runTurn(input: {
  directory: string
  agent: string
  metadata: Record<string, unknown>
  prompt: string
  model: { providerID: string; modelID: string }
}): Promise<{ text: string; sessionID: string; toolFailed: boolean }> {
  let out = { text: "", sessionID: "", toolFailed: false }
  const turn = Effect.gen(function* () {
    const prompt = yield* SessionPrompt.Service
    const sessions = yield* Session.Service
    const chat = yield* sessions.create({ title: `repair-${input.agent}`, metadata: input.metadata })
    yield* prompt.prompt({
      sessionID: chat.id,
      agent: input.agent,
      model: input.model as never,
      parts: [{ type: "text", text: input.prompt }],
    })
    // A failed or interrupted agent turn must fail the attempt: do NOT ignore
    // the loop's failure. The exit is checked after the effect completes.
    yield* prompt.loop({ sessionID: chat.id })
    const msgs = yield* sessions.messages({ sessionID: chat.id })
    const assistant = msgs.filter((m) => m.info.role === "assistant").at(-1)
    const toolFailed = msgs.some((m) =>
      m.parts.some((p: any) => p.type === "tool" && p.state?.status === "error"),
    )
    out = {
      text:
        assistant?.parts
          .filter((p) => p.type === "text")
          .map((p: { text: string }) => p.text)
          .join(" ")
          .trim() ?? "",
      sessionID: String(chat.id),
      toolFailed,
    }
  })
  // Bind the turn to an instance whose directory IS the repair worktree (or the
  // detached candidate checkout), so every path the tools resolve is confined to
  // it. Uses the app runtime + instance lifecycle (not a test fixture).
  const work = InstanceStore.Service.use((store) => store.provide({ directory: input.directory }, turn))
  const exit = await AppRuntime.runPromiseExit(work)
  if (Exit.isFailure(exit)) {
    throw new Error(`agent turn failed: ${String(exit.cause).slice(0, 400)}`)
  }
  return out
}

/**
 * Parse the verifier's verdict from its reply text. This is an EXACT standalone
 * parser, never a substring match:
 *
 * - `NOT VERIFIED` and `UNVERIFIED` are explicit negatives (REJECTED), never
 *   VERIFIED.
 * - An explicit `Verdict: <token>` declaration wins.
 * - Otherwise every exact standalone verdict token is collected; a single
 *   verdict is used, and multi-token/ambiguous, missing or empty output yields
 *   INSUFFICIENT_EVIDENCE — never VERIFIED.
 * - A failed tool execution during the turn always yields INSUFFICIENT_EVIDENCE.
 */
const VERDICT_TOKEN_RE =
  /^(VERIFIED_WITH_LIMITATIONS|VERIFIED WITH LIMITATIONS|INSUFFICIENT_EVIDENCE|INSUFFICIENT EVIDENCE|VERIFIED|REJECTED)\b/i

function canonicalVerdict(raw: string): RepairVerdict | undefined {
  const normalized = raw
    .trim()
    .replace(/^[#>*`\s]+/, "")
    .replace(/[*`\s.,;:!]+$/g, "")
    .replace(/\s+/g, " ")
    .toUpperCase()
  if (normalized === "VERIFIED") return "VERIFIED"
  if (normalized === "VERIFIED_WITH_LIMITATIONS" || normalized === "VERIFIED WITH LIMITATIONS")
    return "VERIFIED_WITH_LIMITATIONS"
  if (normalized === "REJECTED") return "REJECTED"
  if (normalized === "INSUFFICIENT_EVIDENCE" || normalized === "INSUFFICIENT EVIDENCE")
    return "INSUFFICIENT_EVIDENCE"
  return undefined
}

function isNegatedVerdict(raw: string): boolean {
  const normalized = raw
    .replace(/[*`]/g, "")
    .replace(/\s+/g, " ")
    .toUpperCase()
  return /\bNOT\s+VERIFIED\b/.test(normalized) || /\bUNVERIFIED\b/.test(normalized) || /\bNOT_VERIFIED\b/.test(normalized)
}

/**
 * Parse the verifier's verdict. This is an EXACT standalone parser, never a
 * substring match:
 *
 * - `NOT VERIFIED` and `UNVERIFIED` anywhere in the reply are explicit
 *   negatives (REJECTED), never VERIFIED.
 * - A declaration line such as `Verdict: VERIFIED` (or `Final verdict - ...`)
 *   is structured and wins only when it is unambiguous.
 * - Otherwise only a line that is exactly one verdict token counts. A verdict
 *   word embedded in prose does not count.
 * - Ambiguous/conflicting, missing or empty output yields INSUFFICIENT_EVIDENCE
 *   — never VERIFIED.
 * - A failed tool execution during the turn always yields INSUFFICIENT_EVIDENCE.
 */
export function parseVerdict(text: string, opts: { toolFailed?: boolean } = {}): RepairVerdict {
  if (opts.toolFailed) return "INSUFFICIENT_EVIDENCE"
  const raw = (text ?? "").trim()
  if (!raw) return "INSUFFICIENT_EVIDENCE"
  const upper = raw.toUpperCase()
  // Explicit negations always win and can never produce VERIFIED.
  if (/\bNOT\s+VERIFIED\b/.test(upper) || /\bUNVERIFIED\b/.test(upper) || /\bNOT_VERIFIED\b/.test(upper)) {
    return "REJECTED"
  }

  const declarations: RepairVerdict[] = []
  const standalone: RepairVerdict[] = []
  let invalidDeclaration = false

  for (const original of raw.split(/\r?\n/)) {
    const cleaned = original
      .trim()
      .replace(/^#+\s*/, "")
      .replace(/^[-*+]\s+/, "")
      .replace(/\*\*/g, "")
      .replace(/`/g, "")
      .trim()
    if (!cleaned) continue

    // Structured declaration: "Verdict: VERIFIED", "**Final verdict:** ...",
    // "Verdict - REJECTED", "Verdict is ...".
    const declaration = cleaned.match(/^(?:(?:final|overall)\s+)?verdict\s*(?:[:=-]|\bis\b)\s*(.+)$/i)
    if (declaration?.[1]) {
      const value = declaration[1].trim()
      if (isNegatedVerdict(value)) {
        declarations.push("REJECTED")
        continue
      }
      const token = value.match(VERDICT_TOKEN_RE)?.[1]
      const parsed = token ? canonicalVerdict(token) : undefined
      if (parsed) declarations.push(parsed)
      // An all-caps unknown token is a malformed declaration. Other text is
      // explanatory prose (e.g. "**Verdict: defect reproduced.**") and is
      // ignored; only an exact standalone token line may decide the result.
      else if (/^[A-Z][A-Z_]{2,}$/.test(value.split(/\s+/)[0] ?? "")) invalidDeclaration = true
      continue
    }

    // A line that is exactly one token (after markdown/punctuation cleanup).
    const token = canonicalVerdict(cleaned)
    if (token) standalone.push(token)
  }

  if (invalidDeclaration) return "INSUFFICIENT_EVIDENCE"

  const unique = (values: RepairVerdict[]) => [...new Set(values)]
  const declared = unique(declarations)
  if (declared.length > 1) return "INSUFFICIENT_EVIDENCE"
  if (declared.length === 1) {
    const tokens = unique(standalone)
    // A conflicting standalone verdict makes the reply ambiguous.
    if (tokens.some((token) => token !== declared[0])) return "INSUFFICIENT_EVIDENCE"
    return declared[0]!
  }

  const tokens = unique(standalone)
  if (tokens.length !== 1) return "INSUFFICIENT_EVIDENCE"
  return tokens[0]!
}

/** Read the HEAD SHA of the checkout the verifier just inspected (git state). */
async function headSha(dir: string): Promise<string> {
  const { execFile } = await import("node:child_process")
  return new Promise((resolve, reject) => {
    execFile("git", ["rev-parse", "HEAD"], { cwd: dir, timeout: 15_000 }, (error, stdout) => {
      if (error) reject(new Error(`cannot read HEAD of ${dir}: ${error.message}`))
      else resolve(String(stdout).trim())
    })
  })
}

/** Build the production deps that drive real Code Refactor and Verifier turns. */
export function productionRepairDeps(observer?: RepairRunObserver): OrchestrationDeps {
  return {
    async runRepair({ workspace, prompt }): Promise<CodeRefactorHandover> {
      const model = await resolveModel()
      if (!model) throw new Error("no model configured for autonomous repair")
      const binding: RepairBinding = {
        repairId: workspace.repairId,
        worktree: workspace.worktree,
        branch: workspace.branch,
        repo: workspace.repo,
        baseSha: workspace.baseSha,
        protectedRoot: workspace.protectedRoot,
      }
      notify(observer, { phase: "repair", status: "started" })
      let turn: Awaited<ReturnType<typeof runTurn>>
      try {
        turn = await runTurn({
          directory: workspace.worktree,
          agent: "code-refactor",
          metadata: { [REPAIR_METADATA_KEY]: binding },
          prompt,
          model,
        })
      } catch (error) {
        notify(observer, {
          phase: "repair",
          status: "failed",
          error: error instanceof Error ? error.message : String(error),
        })
        throw error
      }
      notify(observer, {
        phase: "repair",
        status: "completed",
        sessionID: turn.sessionID,
        text: turn.text,
      })
      const { execFile } = await import("node:child_process")
      const files = await new Promise<string[]>((resolve) => {
        execFile("git", ["diff", "--name-only", workspace.baseSha], { cwd: workspace.worktree }, (e, out) =>
          resolve(e ? [] : String(out).split("\n").filter(Boolean)),
        )
      })
      const commit = await headSha(workspace.worktree)
      if (commit === workspace.baseSha) throw new Error("code-refactor did not create a repair commit")
      return {
        rootCause: turn.text.slice(0, 600) || "see repair transcript",
        changedFiles: files,
        fixExplanation: turn.text.slice(0, 800),
        regressionTests: files.filter((f) => f.includes("test")),
        commandsRun: [],
        worktree: workspace.worktree,
        branch: workspace.branch,
        baseSha: workspace.baseSha,
        repairCommit: commit,
      }
    },
    async runVerifier({ workspace, candidateCommit, checkout, prompt }): Promise<VerifierReport> {
      const model = await resolveModel()
      if (!model) throw new Error("no model configured for autonomous repair verification")
      const binding: RepairBinding = {
        repairId: workspace.repairId,
        worktree: checkout,
        branch: workspace.branch,
        repo: workspace.repo,
        baseSha: workspace.baseSha,
        protectedRoot: workspace.protectedRoot,
        mode: "verify",
      }
      notify(observer, { phase: "verify", status: "started" })
      let turn: Awaited<ReturnType<typeof runTurn>>
      try {
        turn = await runTurn({
          directory: checkout,
          agent: "verifier",
          metadata: { [REPAIR_METADATA_KEY]: binding },
          prompt: `Candidate commit ${candidateCommit}.\n\n${prompt}`,
          model,
        })
      } catch (error) {
        notify(observer, {
          phase: "verify",
          status: "failed",
          error: error instanceof Error ? error.message : String(error),
        })
        throw error
      }
      // Derive the checked SHA from the checkout's actual git state, not the prompt.
      const checked = await headSha(checkout)
      const verdict = turn.toolFailed
        ? "INSUFFICIENT_EVIDENCE"
        : parseVerdict(turn.text)
      notify(observer, {
        phase: "verify",
        status: "completed",
        sessionID: turn.sessionID,
        text: turn.text,
        verdict,
      })
      return {
        verdict,
        candidateCommit,
        checkedCommit: checked,
        reasons: [
          ...(turn.toolFailed ? ["a tool execution failed during verification"] : []),
          turn.text.slice(0, 800),
        ],
      }
    },
  }
}

/** Wire the production runner into the autonomous repair trigger (idempotent). */
export function installProductionRepairRunner(observer?: RepairRunObserver): void {
  setRepairRunner(productionRepairDeps(observer))
}

export { inFlightRepairs }
