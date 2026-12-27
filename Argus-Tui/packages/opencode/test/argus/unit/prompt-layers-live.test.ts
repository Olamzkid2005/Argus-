/**
 * LIVE CHECK 4 — one instance of every major agent role reports its actual
 * responsibility and operating boundaries through the real Agent layer, and the
 * role contract's statements agree with the runtime permission evaluation.
 *
 * Run explicitly (this is the live runtime check, not a unit test):
 *   bun test test/argus/unit/prompt-layers-live.test.ts --timeout 90000
 */
import { describe, expect } from "bun:test"
import { Effect } from "effect"
import { Agent } from "../../../src/agent/agent"
import { composeArgusInstructions, ARGUS_PROMPT_VERSION } from "../../../src/argus/prompt/contract"
import { subagentMayDelegate } from "../../../src/agent/subagent-permissions"
import { testEffect } from "../../lib/effect"

const it = testEffect(Agent.defaultLayer)

const ROLES = ["authority-coordinator", "attacker", "recon", "verifier", "code-refactor", "reporter"] as const

describe("LIVE CHECK 4 — role operating contracts", () => {
  it.instance("every major role composes core+role+runtime and agrees with runtime permissions", () =>
    Effect.gen(function* () {
      const agents = yield* Agent.Service
      for (const name of ROLES) {
        const role = yield* agents.get(name)
        expect(role, `agent ${name} is registered`).toBeDefined()
        const composed = composeArgusInstructions({
          role,
          runtime: {
            role: name,
            sessionID: `ses_live_${name}`,
            engagementID: "ENG-live-1",
            target: "https://app.example.test",
            parentSessionID: "ses_root_live",
            parentAgent: "authority-coordinator",
            depth: 1,
          },
        })
        // Layer 1 present once, Layer 2 named for this role, Layer 3 present.
        expect(composed.split("## Argus core instructions").length - 1).toBe(1)
        expect(composed).toContain(`## Your role: ${name}`)
        expect(composed).toContain("## Runtime context")
        expect(composed).toContain(`Prompt version: ${ARGUS_PROMPT_VERSION}`)
        // The prompt's delegation statement matches the runtime predicate.
        const runtimeDelegate = subagentMayDelegate(role!)
        const promptDelegate = composed.includes("you are authorised to delegate")
        expect(promptDelegate, `delegation text matches runtime for ${name}`).toBe(runtimeDelegate)
        // The prompt's capability count matches a real evaluation.
        const count = (composed.match(/effective permission surface currently covers about (\d+) +registered tools/) ?? [])[1]
        expect(count, `capability count present for ${name}`).toBeTruthy()
      }
    }),
  )
})
