/**
 * Milestone 4 — layered agent instruction architecture.
 *
 * These tests check the composition, not just strings: the role contract is
 * derived from the role's *effective* permission ruleset, so a role that cannot
 * delegate is told so and a role that can is told so, and the two never drift.
 */
import { describe, expect, test } from "bun:test"
import { Effect } from "effect"
import { Agent } from "../../../src/agent/agent"
import { Permission } from "../../../src/permission"
import { subagentMayDelegate } from "../../../src/agent/subagent-permissions"
import {
  ARGUS_CORE_INSTRUCTIONS,
  ARGUS_PROMPT_VERSION,
  PROMPT_VERSION_KEY,
  composeArgusInstructions,
  renderRoleContract,
  renderRuntimeContext,
} from "../../../src/argus/prompt/contract"
import { testEffect } from "../../lib/effect"

const it = testEffect(Agent.defaultLayer)

function role(input: {
  name: string
  permission: Parameters<typeof Permission.fromConfig>[0]
  description?: string
}) {
  return {
    name: input.name,
    description: input.description ?? `the ${input.name} role`,
    mode: "all" as const,
    permission: Permission.fromConfig(input.permission),
    options: {},
  }
}

describe("milestone 4 — layered agent instructions", () => {
  it.instance("AC4.1/AC4.6 core instructions appear once and are shared by every role", () =>
    Effect.gen(function* () {
      const general = yield* Agent.use.get("general")
      const composed = composeArgusInstructions({
        role: general!,
        runtime: { role: "general", sessionID: "ses_1" },
      })
      const coreCount = composed.split(ARGUS_CORE_INSTRUCTIONS).length - 1
      expect(coreCount).toBe(1)
      expect(composed).toContain("## Argus core instructions")
      expect(composed).toContain("## Your role: general")
      expect(composed).toContain("## Runtime context")
      expect(composed).toContain(`Prompt version: ${ARGUS_PROMPT_VERSION}`)
    }),
  )

  it.instance("AC4.3 a role that cannot delegate is told so and the runtime agrees", () =>
    Effect.gen(function* () {
      const general = yield* Agent.use.get("general")
      const contract = renderRoleContract(general!)
      expect(subagentMayDelegate(general!)).toBe(false)
      expect(contract).toContain("NOT authorised to delegate")
      expect(contract).not.toContain("you are authorised to delegate")
    }),
  )

  it.instance("AC4.3 a role that can delegate is told so and the runtime agrees", () =>
    Effect.sync(() => {
      // The real attacker role declares an explicit task grant alongside its
      // wildcard (security-roles.ts), which is what the runtime checks.
      const attacker = role({ name: "attacker", permission: { "*": "allow", task: "allow" } })
      const contract = renderRoleContract(attacker)
      expect(subagentMayDelegate(attacker)).toBe(true)
      expect(contract).toContain("you are authorised to delegate")
    }),
  )

  it.instance("role contract reflects collaboration and capability surfaces the role lacks", () =>
    Effect.sync(() => {
      const locked = role({ name: "locked", permission: { "*": "deny" } })
      const contract = renderRoleContract(locked)
      expect(contract).toContain("`argus-collaboration` is not available to your role")
      expect(contract).toContain("`argus-intelligence` is not available to your role")
      expect(contract).toContain("do not rely on `todowrite`")
    }),
  )

  it.instance("AC4.4 runtime context carries session, engagement, parent and depth", () =>
    Effect.sync(() => {
      const text = renderRuntimeContext({
        role: "attacker",
        sessionID: "ses_child",
        engagementID: "ENG-abc-1",
        target: "https://app.example.test",
        parentSessionID: "ses_parent",
        parentAgent: "authority-coordinator",
        depth: 2,
        permittedTools: ["bash", "read"],
        deniedTools: ["edit"],
      })
      expect(text).toContain("Role: attacker")
      expect(text).toContain("Session: ses_child")
      expect(text).toContain("Engagement: ENG-abc-1")
      expect(text).toContain("Authorised target: https://app.example.test")
      expect(text).toContain("Parent session: ses_parent (authority-coordinator)")
      expect(text).toContain("Delegation depth: 2")
      expect(text).toContain("Permitted tools: bash, read")
      expect(text).toContain("Denied tools: edit")
    }),
  )

  it.instance("AC4.4 an ordinary unbound session is told it has no engagement", () =>
    Effect.sync(() => {
      const text = renderRuntimeContext({ role: "build", sessionID: "ses_plain" })
      expect(text).toContain("Engagement: none")
      expect(text).toContain("do not start a security engagement unless the user asks")
      expect(text).toContain("Root agent (no parent)")
    }),
  )

  it.instance("AC4.5 the composition version is a stable auditable string", () =>
    Effect.sync(() => {
      expect(ARGUS_PROMPT_VERSION).toMatch(new RegExp("^argus[.]prompt[.]v[0-9]+$"))
      expect(PROMPT_VERSION_KEY).toBe("argus.promptVersion")
      const text = composeArgusInstructions({
        role: role({ name: "verifier", permission: { "*": "deny" } }),
        runtime: { role: "verifier", sessionID: "ses_audit" },
      })
      expect(text).toContain(ARGUS_PROMPT_VERSION)
    }),
  )
})
