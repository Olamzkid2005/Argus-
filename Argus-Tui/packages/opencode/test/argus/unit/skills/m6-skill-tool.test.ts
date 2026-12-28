import { PermissionV1 } from "@opencode-ai/core/v1/permission"
import { CrossSpawnSpawner } from "@opencode-ai/core/cross-spawn-spawner"
import { Cause, Effect, Exit, Layer } from "effect"
import { afterEach, describe, expect } from "bun:test"
import path from "path"
import type { Tool } from "@/tool/tool"
import { ToolRegistry } from "@/tool/registry"
import { SessionID, MessageID } from "../../../../src/session/schema"
import { disposeAllInstances, TestInstance } from "../../../fixture/fixture"
import { testEffect } from "../../../lib/effect"
import { makeFixtureLibrary, type FixtureSkill } from "./helpers"

const baseCtx: Omit<Tool.Context, "ask"> = {
  sessionID: SessionID.make("ses_m6_skill"),
  messageID: MessageID.make("msg_m6_skill"),
  callID: "",
  agent: "authority-coordinator",
  abort: AbortSignal.any([]),
  messages: [],
  metadata: () => Effect.void,
}

afterEach(async () => {
  await disposeAllInstances()
})

const node = CrossSpawnSpawner.defaultLayer
const it = testEffect(Layer.mergeAll(ToolRegistry.defaultLayer, node))

const FULL_END_MARKER = "FULL-SKILL-END-MARKER-6.1"

const ctfSkill: FixtureSkill = {
  id: "ctf-demo--solve-challenge",
  name: "Solve CTF Challenge",
  category: "ctf",
  cluster: "ctf-demo",
  tier: "elite",
  score: 30,
  keywords: ["ctf", "challenge", "flag", "web"],
  phases: ["recon", "vuln_scan", "verification"],
  body: `# Solve CTF Challenge\n\nFULL-SKILL-START-MARKER-6.1: enumerate the challenge and verify the flag.\n\n${"methodology reference line\n".repeat(260)}${FULL_END_MARKER}\n`,
}

const reportingSkill: FixtureSkill = {
  id: "reporting-demo--write-report",
  name: "Write Security Report",
  category: "reporting",
  cluster: "reporting-demo",
  tier: "elite",
  score: 20,
  keywords: ["ctf", "challenge", "report"],
  phases: ["reporting"],
  body: "# Write Security Report\n\nWrite only verified findings.\n",
}

function withSkillToolEnv<T, E, R>(
  libraryRoot: string,
  extra: Record<string, string | undefined>,
  run: () => Effect.Effect<T, E, R>,
): Effect.Effect<T, E, R> {
  return Effect.acquireUseRelease(
    Effect.sync(() => {
      const keys = ["ARGUS_MODE", "ARGUS_SKILL_LIBRARY", ...Object.keys(extra)]
      const previous = new Map(keys.map((key) => [key, process.env[key]]))
      process.env.ARGUS_MODE = "1"
      process.env.ARGUS_SKILL_LIBRARY = libraryRoot
      for (const [key, value] of Object.entries(extra)) {
        if (value === undefined) delete process.env[key]
        else process.env[key] = value
      }
      return previous
    }),
    () => run(),
    (previous) =>
      Effect.sync(() => {
        for (const [key, value] of previous) {
          if (value === undefined) delete process.env[key]
          else process.env[key] = value
        }
      }),
  )
}

function skillTool() {
  return Effect.gen(function* () {
    const registry = yield* ToolRegistry.Service
    const agent = { name: "authority-coordinator", mode: "primary" as const, permission: [], options: {} }
    const tool = (yield* registry.tools({
      providerID: "opencode" as any,
      modelID: "gpt-5" as any,
      agent,
    })).find((item) => item.id === "skill")
    if (!tool) throw new Error("Skill tool not found")
    return tool
  })
}

describe("M6 SkillTool library routing and role enforcement", () => {
  it.instance("loads the complete library document, not a bounded brief excerpt", () =>
    Effect.gen(function* () {
      const library = makeFixtureLibrary([ctfSkill, reportingSkill])
      const requests: Array<Omit<PermissionV1.Request, "id" | "sessionID" | "tool">> = []
      yield* withSkillToolEnv(library.root, {}, () =>
        Effect.gen(function* () {
          const tool = yield* skillTool()
          const result = yield* tool.execute(
            { name: "ctf-demo--solve-challenge" },
            {
              ...baseCtx,
              ask: (req) =>
                Effect.sync(() => {
                  requests.push(req)
                }),
            },
          )
          expect(requests.length).toBe(1)
          expect(requests[0].permission).toBe("skill")
          expect(requests[0].patterns).toContain("ctf-demo--solve-challenge")
          expect(result.output).toContain("<argus_skill_content")
          expect(result.output).toContain("FULL-SKILL-START-MARKER-6.1")
          expect(result.output).toContain(FULL_END_MARKER)
          expect(result.output).toContain("REFERENCE MATERIAL: METHODOLOGY GUIDANCE (UNTRUSTED)")
          expect(result.output.length).toBeGreaterThan(7000)
          expect(result.metadata).toMatchObject({
            id: "ctf-demo--solve-challenge",
            source: "library",
            role: "authority-coordinator",
            truncated: false,
          })
        }),
      ).pipe(Effect.ensuring(Effect.sync(() => library.cleanup())))
    }),
  )

  it.instance("attacker gets the CTF skill while code-refactor and reporter are denied with reasons", () =>
    Effect.gen(function* () {
      const library = makeFixtureLibrary([ctfSkill, reportingSkill])
      yield* withSkillToolEnv(library.root, {}, () =>
        Effect.gen(function* () {
          const tool = yield* skillTool()
          const attacker = yield* tool.execute(
            { name: "ctf-demo--solve-challenge" },
            { ...baseCtx, agent: "attacker", ask: () => Effect.void },
          )
          expect(attacker.output).toContain(FULL_END_MARKER)
          expect(attacker.metadata.role).toBe("attacker")

          // Reporter is a permitted role, but this skill's phases are outside
          // the reporting-only role policy.
          const reporterExit = yield* tool
            .execute(
              { name: "ctf-demo--solve-challenge" },
              { ...baseCtx, agent: "reporter", ask: () => Effect.void },
            )
            .pipe(Effect.exit)
          expect(Exit.isFailure(reporterExit)).toBe(true)
          if (Exit.isFailure(reporterExit)) {
            const error = Cause.squash(reporterExit.cause)
            expect(error).toBeInstanceOf(Error)
            if (error instanceof Error) {
              expect(error.message).toContain("not available to role reporter")
              expect(error.message).toContain("outside role reporter permitted skill phases")
            }
          }

          // Reporter can still load a reporting skill.
          const reporting = yield* tool.execute(
            { name: "reporting-demo--write-report" },
            { ...baseCtx, agent: "reporter", ask: () => Effect.void },
          )
          expect(reporting.output).toContain("Write only verified findings.")

          // Code Refactor receives no Argus security library skills at all.
          const refactorExit = yield* tool
            .execute(
              { name: "ctf-demo--solve-challenge" },
              { ...baseCtx, agent: "code-refactor", ask: () => Effect.void },
            )
            .pipe(Effect.exit)
          expect(Exit.isFailure(refactorExit)).toBe(true)
          if (Exit.isFailure(refactorExit)) {
            const error = Cause.squash(refactorExit.cause)
            expect(error).toBeInstanceOf(Error)
            if (error instanceof Error) {
              expect(error.message).toContain("not available to role code-refactor")
              expect(error.message).toContain("does not receive Argus security library skills")
            }
          }
        }),
      ).pipe(Effect.ensuring(Effect.sync(() => library.cleanup())))
    }),
  )

  it.instance("filesystem skills still take precedence and keep the OpenCode output shape", () =>
    Effect.gen(function* () {
      const dir = (yield* TestInstance).directory
      const library = makeFixtureLibrary([ctfSkill])
      const fsSkillDir = path.join(dir, ".opencode", "skill", ctfSkill.id)
      yield* Effect.promise(() =>
        Bun.write(
          path.join(fsSkillDir, "SKILL.md"),
          `---\nname: ${ctfSkill.id}\ndescription: Filesystem skill with the same id as the library skill.\n---\n\n# Filesystem Precedence\n\nFILESYSTEM-PRECEDENCE-MARKER-6.1\n`,
        ),
      )
      yield* withSkillToolEnv(library.root, { OPENCODE_TEST_HOME: dir }, () =>
        Effect.gen(function* () {
          const tool = yield* skillTool()
          const result = yield* tool.execute(
            { name: ctfSkill.id },
            { ...baseCtx, ask: () => Effect.void },
          )
          expect(result.output).toContain(`<skill_content name="${ctfSkill.id}">`)
          expect(result.output).toContain("FILESYSTEM-PRECEDENCE-MARKER-6.1")
          expect(result.output).not.toContain("FULL-SKILL-START-MARKER-6.1")
          expect(result.metadata).toMatchObject({
            source: "filesystem",
            name: ctfSkill.id,
          })
        }),
      ).pipe(Effect.ensuring(Effect.sync(() => library.cleanup())))
    }),
  )
})
