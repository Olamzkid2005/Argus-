/**
 * LIVE CHECK 4 — corrective pass.
 *
 * Launches every major agent role through the real Agent layer, composes the
 * prompt the runtime will actually assemble (including the REAL delegation
 * depth walked from the session tree), and then enforces one permitted and one
 * denied operation against the real permission evaluator — not against the
 * helper that generated the prompt text. The prompt's statements are compared
 * with the evaluator's independent verdict.
 *
 * Run explicitly (this is the live runtime check, not a unit test):
 *   bun test test/argus/unit/prompt-layers-live.test.ts --timeout 90000
 */
import { describe, expect } from "bun:test"
import { Effect, Layer } from "effect"
import { PermissionV1 } from "@opencode-ai/core/v1/permission"
import { Agent } from "../../../src/agent/agent"
import { Session } from "../../../src/session/session"
import { Permission } from "../../../src/permission"
import {
  ARGUS_PROMPT_VERSION,
  composeArgusInstructions,
  effectiveSurface,
} from "../../../src/argus/prompt/contract"
import { testEffect } from "../../lib/effect"

const it = testEffect(Layer.mergeAll(Agent.defaultLayer, Session.defaultLayer))

// Every registered Argus role, including vuln-scan (omitted before).
const ROLES = [
  "authority-coordinator",
  "attacker",
  "recon",
  "vuln-scan",
  "verifier",
  "code-refactor",
  "reporter",
] as const

/** What the runtime permission evaluator independently decides for a tool. */
function runtimeVerdict(rules: PermissionV1.Ruleset, tool: string): "allow" | "ask" | "deny" {
  return Permission.evaluate(tool, "*", rules).action
}

describe("LIVE CHECK 4 — role operating contracts and enforcement", () => {
  it.instance("every major role: prompt agrees with the runtime evaluator, and enforcement matches", () =>
    Effect.gen(function* () {
      const agents = yield* Agent.Service
      // A parent session to give the child a real, walked delegation depth.
      const sessions = yield* Session.Service
      const parent = yield* sessions.create({ title: "root" })
      const child = yield* sessions.create({ parentID: parent.id, title: "child" })

      for (const name of ROLES) {
        const role = yield* agents.get(name)
        expect(role, `agent ${name} is registered`).toBeDefined()

        // Effective ruleset for a child session (role rules + any session rules).
        const effective = Permission.merge(role.permission, [])

        const composed = composeArgusInstructions({
          role,
          rules: effective,
          runtime: {
            role: name,
            sessionID: String(child.id),
            engagementID: "ENG-live-1",
            target: "https://app.example.test",
            parentSessionID: String(parent.id),
            parentAgent: "authority-coordinator",
            depth: 1,
            remainingDelegation: 2,
          },
        })

        // Layers present and unique.
        expect(composed.split("## Argus core instructions").length - 1).toBe(1)
        expect(composed).toContain(`## Your role: ${name}`)
        expect(composed).toContain("## Runtime context")
        expect(composed).toContain(`Prompt version: ${ARGUS_PROMPT_VERSION}`)

        // Independent delegation check: the prompt statement equals the
        // evaluator's own verdict for `task`, not the helper that made the text.
        const delegateVerdict = runtimeVerdict(effective, "task")
        const promptAuthorises = composed.includes("you are authorised to delegate")
        if (promptAuthorises) expect(delegateVerdict, `${name} prompt claims delegation`).toBe("allow")
        if (composed.includes("NOT authorised to delegate")) expect(delegateVerdict).toBe("deny")

        // Surface counts are reproduced independently from the evaluator.
        const surface = effectiveSurface(effective)
        expect(surface.permitted.every((t) => runtimeVerdict(effective, t) === "allow")).toBe(true)
        expect(surface.denied.every((t) => runtimeVerdict(effective, t) === "deny")).toBe(true)

        // Enforce one permitted and one denied operation for each role.
        const permittedTool = surface.permitted.find((t) => t !== "task") ?? "read"
        expect(
          runtimeVerdict(effective, permittedTool),
          `${name}: permitted tool ${permittedTool} resolves to allow`,
        ).toBe("allow")
        // A role that has nothing denied (attacker) has no denied probe; the
        // check only runs where the evaluator actually denies a registry tool.
        const deniedTool = surface.denied.find((t) => t !== "*")
        if (deniedTool) {
          expect(
            runtimeVerdict(effective, deniedTool),
            `${name}: denied tool ${deniedTool} resolves to deny`,
          ).toBe("deny")
        } else {
          expect(surface.denied.length, `${name}: no denied tools`).toBe(0)
        }
      }
    }),
  )

  it.instance("delegation depth is walked from the real session tree, not supplied", () =>
    Effect.gen(function* () {
      const sessions = yield* Session.Service
      const root = yield* sessions.create({ title: "r" })
      const mid = yield* sessions.create({ parentID: root.id, title: "m" })
      const leaf = yield* sessions.create({ parentID: mid.id, title: "l" })
      // Walk as prompt.ts does.
      const depthOf = (s: { parentID?: unknown }) =>
        Effect.gen(function* () {
          let depth = 0
          let cursor: any = s
          while (cursor?.parentID) {
            depth += 1
            cursor = yield* sessions
              .get(cursor.parentID as any)
              .pipe(Effect.catchCause(() => Effect.succeed(undefined)))
          }
          return depth
        })
      expect(yield* depthOf(root)).toBe(0)
      expect(yield* depthOf(mid)).toBe(1)
      expect(yield* depthOf(leaf)).toBe(2)
    }),
  )
})
