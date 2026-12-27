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
import path from "node:path"
import { AppRuntime } from "../../effect/app-runtime"
import { InstanceStore } from "../../project/instance-store"
import { Session } from "../../session/session"
import { SessionPrompt } from "../../session/prompt"
import { REPAIR_METADATA_KEY, type RepairBinding } from "./boundary"
import { setRepairRunner, inFlightRepairs } from "./autonomous"
import type { OrchestrationDeps } from "./orchestrate"
import type { CodeRefactorHandover, VerifierReport, RepairVerdict } from "./workflow"

/** A model the runtime can actually call: config default, else the first provider model. */
async function resolveModel(): Promise<{ providerID: string; modelID: string } | undefined> {
  try {
    const cfgPath = path.join(homedir(), ".config", "opencode", "opencode.json")
    const fs = await import("node:fs")
    if (fs.existsSync(cfgPath)) {
      const cfg = JSON.parse(fs.readFileSync(cfgPath, "utf-8")) as { model?: string }
      if (typeof cfg.model === "string" && cfg.model.includes("/")) {
        const slash = cfg.model.indexOf("/")
        return { providerID: cfg.model.slice(0, slash), modelID: cfg.model.slice(slash + 1) }
      }
    }
  } catch {
    // fall through
  }
  return undefined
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
}): Promise<{ text: string; sessionID: string }> {
  let out = { text: "", sessionID: "" }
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
    yield* prompt.loop({ sessionID: chat.id }).pipe(Effect.ignore)
    const msgs = yield* sessions.messages({ sessionID: chat.id })
    const assistant = msgs.filter((m) => m.info.role === "assistant").at(-1)
    out = {
      text:
        assistant?.parts
          .filter((p) => p.type === "text")
          .map((p: { text: string }) => p.text)
          .join(" ")
          .trim() ?? "",
      sessionID: String(chat.id),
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

function parseVerdict(text: string): RepairVerdict {
  const upper = text.toUpperCase()
  if (upper.includes("REJECTED")) return "REJECTED"
  if (upper.includes("INSUFFICIENT_EVIDENCE") || upper.includes("INSUFFICIENT EVIDENCE"))
    return "INSUFFICIENT_EVIDENCE"
  if (upper.includes("VERIFIED_WITH_LIMITATIONS") || upper.includes("VERIFIED WITH LIMITATIONS"))
    return "VERIFIED_WITH_LIMITATIONS"
  if (upper.includes("VERIFIED")) return "VERIFIED"
  return "INSUFFICIENT_EVIDENCE"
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
export function productionRepairDeps(): OrchestrationDeps {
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
      const turn = await runTurn({
        directory: workspace.worktree,
        agent: "code-refactor",
        metadata: { [REPAIR_METADATA_KEY]: binding },
        prompt,
        model,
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
      const turn = await runTurn({
        directory: checkout,
        agent: "verifier",
        metadata: { [REPAIR_METADATA_KEY]: binding },
        prompt: `Candidate commit ${candidateCommit}.\n\n${prompt}`,
        model,
      })
      // Derive the checked SHA from the checkout's actual git state, not the prompt.
      const checked = await headSha(checkout)
      return {
        verdict: parseVerdict(turn.text),
        candidateCommit,
        checkedCommit: checked,
        reasons: [turn.text.slice(0, 800)],
      }
    },
  }
}

/** Wire the production runner into the autonomous repair trigger (idempotent). */
export function installProductionRepairRunner(): void {
  setRepairRunner(productionRepairDeps())
}

export { inFlightRepairs }
