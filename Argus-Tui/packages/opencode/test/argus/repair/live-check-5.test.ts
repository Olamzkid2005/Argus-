/**
 * Milestone 5 — LIVE CHECK 5 (real agent workflow).
 *
 * A controlled, test-only defect in a temporary git fixture (never production
 * Argus). The orchestration runs the real Code Refactor agent turn (inside an
 * instance actually bound to the isolated repair worktree) and the real
 * Verifier turn on the resulting immutable commit. Gated: needs a configured
 * provider and ARGUS_LIVE_MODEL=1 (plus ARGUS_TEST_ALLOW_LIVE_LLM=1).
 *
 * Run: ARGUS_LIVE_MODEL=1 ARGUS_TEST_ALLOW_LIVE_LLM=1 bun test test/argus/repair/live-check-5.test.ts --timeout 600000
 */
import { expect, test } from "bun:test"
import { execFileSync } from "node:child_process"
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import path from "node:path"
import { homedir } from "node:os"
import { Effect, Exit, Layer } from "effect"
import { orchestrateRepair } from "../../../src/argus/repair/orchestrate"
import { REPAIR_METADATA_KEY, type RepairBinding } from "../../../src/argus/repair/boundary"
import { Session } from "../../../src/session/session"
import { SessionPrompt } from "../../../src/session/prompt"
import { Agent } from "../../../src/agent/agent"
import { Config } from "../../../src/config/config"
import { Permission } from "../../../src/permission"
import { Provider } from "../../../src/provider/provider"
import { Plugin } from "../../../src/plugin"
import { Auth } from "../../../src/auth"
import { Skill } from "../../../src/skill"
import { RuntimeFlags } from "../../../src/effect/runtime-flags"
import { provideInstance, testInstanceStoreLayer } from "../../fixture/fixture"

const live = process.env.ARGUS_LIVE_MODEL === "1" && process.env.ARGUS_TEST_ALLOW_LIVE_LLM === "1"

function modelTarget(): { providerID: string; modelID: string } {
  const cfg = JSON.parse(
    readFileSync(path.join(homedir(), ".config", "opencode", "opencode.json"), "utf-8"),
  ) as { model: string }
  const slash = cfg.model.indexOf("/")
  return { providerID: cfg.model.slice(0, slash), modelID: cfg.model.slice(slash + 1) }
}

function buildFixture(): { dir: string; repo: string; baseSha: string } {
  const dir = mkdtempSync(path.join(tmpdir(), "argus-m5-live-"))
  const repo = path.join(dir, "repo")
  mkdirSync(path.join(repo, "src"), { recursive: true })
  mkdirSync(path.join(repo, "test"), { recursive: true })
  // Test-only injected defect: sum() ignores the offset argument.
  writeFileSync(
    path.join(repo, "src", "sum.ts"),
    "export function sum(values: number[], offset = 0): number {\n  return values.reduce((a, b) => a + b, 0)\n}\n",
  )
  writeFileSync(
    path.join(repo, "test", "sum.test.ts"),
    'import { expect, test } from "bun:test"\nimport { sum } from "../src/sum"\ntest("offset is applied", () => {\n  expect(sum([1, 2, 3], 1)).toBe(5)\n})\n',
  )
  const git = (args: string[], cwd = repo) =>
    execFileSync("git", ["-c", "user.email=t@t", "-c", "user.name=t", ...args], { cwd, encoding: "utf-8" })
  // The fixture is its own repo with its own instance config: carry over the
  // configured provider (usually from the user's ~/.config/opencode/opencode.json)
  // so the agent turn has a model to call. Nothing here hard-codes a key.
  const target = modelTarget()
  const userCfg = JSON.parse(
    readFileSync(path.join(homedir(), ".config", "opencode", "opencode.json"), "utf-8"),
  ) as { provider?: Record<string, unknown> }
  writeFileSync(
    path.join(repo, "opencode.json"),
    JSON.stringify({
      $schema: "https://opencode.ai/config.json",
      provider: { [target.providerID]: userCfg.provider?.[target.providerID] },
    }),
  )
  git(["init", "-q", "-b", "main"])
  git(["add", "-A"])
  git(["commit", "-q", "-m", "fixture base"])
  return { dir, repo, baseSha: git(["rev-parse", "HEAD"]).trim() }
}

/** Run one real agent turn inside an instance bound to `directory`. */
async function runAgentTurn(input: {
  directory: string
  agent: string
  metadata: Record<string, unknown>
  prompt: string
  model: { providerID: string; modelID: string }
}): Promise<{ text: string; sessionID: string }> {
  const layer = Layer.mergeAll(
    SessionPrompt.defaultLayer,
    Session.defaultLayer,
    Agent.defaultLayer,
    Provider.defaultLayer,
    Config.defaultLayer,
    Plugin.defaultLayer,
    Auth.defaultLayer,
    Skill.defaultLayer,
    RuntimeFlags.layer({ experimentalEventSystem: true }),
  )
  let out = { text: "", sessionID: "" }
  const work = Effect.gen(function* () {
          const prompt = yield* SessionPrompt.Service
          const sessions = yield* Session.Service
          const chat = yield* sessions.create({ title: "live5", metadata: input.metadata })
          console.log("LIVE5-SESSION", String(chat.id))
          yield* prompt.prompt({
            sessionID: chat.id,
            agent: input.agent,
            model: input.model as any,
            parts: [{ type: "text", text: input.prompt }],
          })
          const loopExit = yield* prompt.loop({ sessionID: chat.id }).pipe(Effect.exit)
          if (Exit.isFailure(loopExit)) console.log("LIVE5-LOOP-ERR", String(loopExit.cause).slice(0, 600))
          const msgs = yield* sessions.messages({ sessionID: chat.id })
          const assistant = msgs.filter((m) => m.info.role === "assistant").at(-1)
          out = {
            text:
              assistant?.parts
                .filter((p) => p.type === "text")
                .map((p: any) => p.text)
                .join(" ")
                .trim() ?? "",
            sessionID: String(chat.id),
          }
  }).pipe(Effect.provide(layer), provideInstance(input.directory), Effect.provide(testInstanceStoreLayer))
  const exit = await Effect.runPromise(work.pipe(Effect.exit))
  if (Exit.isFailure(exit)) console.log("LIVE5-WORK-ERR", String(exit.cause).slice(0, 900))
  return out
}

test.skipIf(!live)(
  "LIVE CHECK 5 — real Code Refactor + Verifier on a test-only defect",
  async () => {
    const { dir, repo, baseSha } = buildFixture()
    const roots = path.join(dir, "worktrees")
    mkdirSync(roots)
    const model = modelTarget()
    try {
      const result = await orchestrateRepair({
        report: {
          failureId: "repair-live-1",
          component: "argus.fixture.sum",
          operation: "sum(values, offset)",
          errorType: "AssertionError",
          message: "expected sum([1,2,3], 1) to be 5, received 6 — offset argument ignored",
          expected: "sum([1,2,3],1) === 5",
          observed: "sum([1,2,3],1) === 6",
        },
        repo,
        protectedRoot: repo,
        baseSha,
        root: roots,
        maxAttempts: 1,
        deps: {
          async runRepair({ workspace, prompt }) {
            const binding: RepairBinding = {
              repairId: workspace.repairId,
              worktree: workspace.worktree,
              branch: workspace.branch,
              repo: workspace.repo,
              baseSha: workspace.baseSha,
              protectedRoot: workspace.protectedRoot,
            }
            const turn = await runAgentTurn({
              directory: workspace.worktree,
              agent: "code-refactor",
              metadata: { [REPAIR_METADATA_KEY]: binding },
              prompt,
              model,
            })
            const git = (args: string[]) =>
              execFileSync("git", ["-c", "user.email=t@t", "-c", "user.name=t", ...args], {
                cwd: workspace.worktree,
                encoding: "utf-8",
              })
            const commit = git(["rev-parse", "HEAD"]).trim()
            console.log("LIVE5-REPAIR-TURN", JSON.stringify({ sessionID: turn.sessionID, commit, text: turn.text.slice(0, 200) }))
            return {
              rootCause: "sum() ignores its offset argument",
              changedFiles: ["src/sum.ts"],
              fixExplanation: turn.text.slice(0, 400) || "applied offset",
              regressionTests: ["test/sum.test.ts"],
              commandsRun: [{ command: "bun test test/sum.test.ts", result: "see verifier" }],
              worktree: workspace.worktree,
              branch: workspace.branch,
              baseSha: workspace.baseSha,
              repairCommit: commit,
            }
          },
          async runVerifier({ workspace, candidateCommit, prompt }) {
            // The verifier runs in its own read-only context (mode: verify): it
            // may read the worktree and run read-only commands, never mutate it.
            const binding: RepairBinding = {
              repairId: workspace.repairId,
              worktree: workspace.worktree,
              branch: workspace.branch,
              repo: workspace.repo,
              baseSha: workspace.baseSha,
              protectedRoot: workspace.protectedRoot,
              mode: "verify",
            }
            const turn = await runAgentTurn({
              directory: workspace.worktree,
              agent: "verifier",
              metadata: { [REPAIR_METADATA_KEY]: binding },
              prompt: `Candidate commit ${candidateCommit}.\n\n${prompt}`,
              model,
            })
            const upper = turn.text.toUpperCase()
            const verdict = upper.includes("REJECTED")
              ? "REJECTED"
              : upper.includes("INSUFFICIENT_EVIDENCE") || upper.includes("INSUFFICIENT EVIDENCE")
                ? "INSUFFICIENT_EVIDENCE"
                : upper.includes("VERIFIED_WITH_LIMITATIONS") || upper.includes("VERIFIED WITH LIMITATIONS")
                  ? "VERIFIED_WITH_LIMITATIONS"
                  : upper.includes("VERIFIED")
                    ? "VERIFIED"
                    : "INSUFFICIENT_EVIDENCE"
            console.log("LIVE5-VERIFIER-TURN", JSON.stringify({ sessionID: turn.sessionID, verdict, text: turn.text.slice(0, 400) }))
            // The verifier reports exactly the candidate commit it was asked to review.
            return { verdict, candidateCommit, checkedCommit: candidateCommit, reasons: [turn.text.slice(0, 800)] }
          },
        },
      })

      console.log("LIVE5-RESULT", JSON.stringify({
        started: result.started,
        cls: result.classification.cls,
        branch: result.workspace?.branch,
        worktree: result.workspace?.worktree,
        repairCommit: result.handover?.repairCommit,
        verdict: result.verification?.verdict,
        decision: result.decision,
        autoMerged: result.integration?.autoMerged,
      }))

      expect(result.started).toBe(true)
      expect(result.classification.cls).toBe("argus_defect")
      expect(result.workspace?.branch).toBe("repair/repair-live-1")
      expect(existsSync(result.workspace!.worktree)).toBe(true)
      // The repair actually committed something different from the base.
      expect(result.handover?.repairCommit).not.toBe(baseSha)
      expect(result.verification).toBeDefined()
      // AC5.7: nothing merged — the original tree is untouched.
      const mainHead = execFileSync("git", ["rev-parse", "main"], { cwd: repo, encoding: "utf-8" }).trim()
      expect(mainHead).toBe(baseSha)
      expect(result.integration?.autoMerged ?? false).toBe(false)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  },
  900_000,
)
