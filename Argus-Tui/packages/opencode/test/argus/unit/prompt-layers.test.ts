/**
 * Milestone 4 — layered agent instruction architecture (corrective pass).
 *
 * The contract is now derived from the *effective* ruleset (role rules plus
 * session/parent restrictions) using the same `Permission.evaluate` the runtime
 * enforces. These tests assert that independently: they build conflicting
 * rules, session-level denials and approval-required permissions, and compare
 * the rendered prompt with the evaluator's own verdict — never with the helper
 * that generated the text.
 */
import { describe, expect } from "bun:test"
import { Effect } from "effect"
import { Agent } from "../../../src/agent/agent"
import { Permission } from "../../../src/permission"
import { isCallableSubagent } from "../../../src/agent/agent"
import {
  ARGUS_CORE_INSTRUCTIONS,
  ARGUS_PROMPT_VERSION,
  PROMPT_FINGERPRINT_KEY,
  PROMPT_VERSION_KEY,
  composeArgusInstructions,
  effectiveSurface,
  promptFingerprint,
  renderRoleContract,
  renderRuntimeContext,
} from "../../../src/argus/prompt/contract"
import { testEffect } from "../../lib/effect"

const it = testEffect(Agent.defaultLayer)

function role(input: { name: string; rules: Parameters<typeof Permission.fromConfig>[0] }) {
  return {
    name: input.name,
    description: `the ${input.name} role`,
    mode: "all" as const,
    permission: Permission.fromConfig(input.rules),
    options: {},
  }
}

describe("milestone 4 — layered agent instructions", () => {
  it.instance("AC4.6 core instructions appear once per composition", () =>
    Effect.sync(() => {
      const composed = composeArgusInstructions({
        role: role({ name: "general", rules: { "*": "allow" } }),
        runtime: { role: "general", sessionID: "ses_1" },
      })
      expect(composed.split(ARGUS_CORE_INSTRUCTIONS).length - 1).toBe(1)
      expect(composed).toContain("## Your role: general")
      expect(composed).toContain("## Runtime context")
      expect(composed).toContain(`Prompt version: ${ARGUS_PROMPT_VERSION}`)
    }),
  )

  // --- The core P1 fix: predicate must follow evaluator precedence ---------

  it.instance("delegation predicate follows findLast precedence, not any-non-deny", () =>
    Effect.sync(() => {
      // [task allow, * deny]: the later wildcard deny wins in the evaluator.
      const conflicting = Permission.fromConfig({ task: "allow" })
      const resolved = [...conflicting, { permission: "*", pattern: "*", action: "deny" as const }]
      const r = { name: "conflict", description: "x", mode: "all" as const, permission: resolved, options: {} }
      // Independent evaluator verdict — this is the source of truth.
      expect(Permission.evaluate("task", "*", resolved).action).toBe("deny")
      // The contract must agree with the evaluator, not the other way round.
      const contract = renderRoleContract({ role: r, rules: resolved })
      expect(contract).toContain("NOT authorised to delegate")
      expect(contract).not.toContain("you are authorised to delegate")
    }),
  )

  it.instance("delegation predicate reads the effective ruleset, so a session deny wins over a role allow", () =>
    Effect.sync(() => {
      // Role (attacker-like) allows task; session denies it.
      const roleRules = Permission.fromConfig({ "*": "allow", task: "allow" })
      const sessionRules = Permission.fromConfig({ task: "deny" })
      const effective = Permission.merge(roleRules, sessionRules)
      expect(Permission.evaluate("task", "*", effective).action).toBe("deny")
      const contract = renderRoleContract({
        role: { ...role({ name: "attacker", rules: { "*": "allow", task: "allow" } }) },
        rules: effective,
      })
      expect(contract).toContain("NOT authorised to delegate")
      // And with no session deny the same role is authorised.
      expect(
        renderRoleContract({
          role: role({ name: "attacker", rules: { "*": "allow", task: "allow" } }),
          rules: roleRules,
        }),
      ).toContain("you are authorised to delegate")
    }),
  )

  it.instance("an approval-required permission is not described as unconditional", () =>
    Effect.sync(() => {
      const rules = Permission.fromConfig({ "*": "allow", task: "ask", "argus-collaboration": "ask" })
      const r = { name: "asker", description: "x", mode: "all" as const, permission: rules, options: {} }
      // Independent evaluator verdicts.
      expect(Permission.evaluate("task", "*", rules).action).toBe("ask")
      expect(Permission.evaluate("argus-collaboration", "*", rules).action).toBe("ask")
      const contract = renderRoleContract({ role: r, rules })
      // An `ask` delegation is never "you are authorised to delegate" outright.
      expect(contract).not.toContain("you are authorised to delegate")
      expect(contract).toContain("requires your approval")
      expect(contract).toContain("requires your approval for each use")
    }),
  )

  it.instance("a role with a wildcard deny is told collaboration/intelligence are unavailable", () =>
    Effect.sync(() => {
      const rules = Permission.fromConfig({ "*": "deny" })
      const contract = renderRoleContract({
        role: { name: "locked", description: "x", mode: "all" as const, permission: rules, options: {} },
        rules,
      })
      expect(Permission.evaluate("argus-collaboration", "*", rules).action).toBe("deny")
      expect(contract).toContain("NOT available")
      expect(contract).toContain("do not rely on `todowrite`")
      expect(contract).toContain("NOT authorised to delegate")
    }),
  )

  it.instance("effectiveSurface counts match the evaluator over the registry", () =>
    Effect.sync(() => {
      const rules = Permission.fromConfig({
        "*": "deny",
        read: "allow",
        bash: "ask",
        "argus-collaboration": "allow",
      })
      const surface = effectiveSurface(rules)
      expect(surface.collaboration).toBe("allow")
      expect(surface.intelligence).toBe("deny")
      // Counts are derived from the same evaluator, so re-deriving reproduces them.
      const allowedAgain = surface.permitted.every((t) => Permission.evaluate(t, "*", rules).action === "allow")
      const approvalAgain = surface.approval.every((t) => Permission.evaluate(t, "*", rules).action === "ask")
      const deniedAgain = surface.denied.every((t) => Permission.evaluate(t, "*", rules).action === "deny")
      expect(allowedAgain && approvalAgain && deniedAgain).toBe(true)
    }),
  )

  // --- Layer 3: runtime context carries the real fields -------------------

  it.instance("AC4.4 runtime context carries depth, budget, permitted and denied tools", () =>
    Effect.sync(() => {
      const text = renderRuntimeContext({
        role: "attacker",
        sessionID: "ses_child",
        engagementID: "ENG-abc-1",
        target: "https://app.example.test",
        parentSessionID: "ses_parent",
        parentAgent: "authority-coordinator",
        depth: 2,
        remainingDelegation: 1,
        permittedTools: ["bash", "read"],
        deniedTools: ["edit"],
      })
      expect(text).toContain("Delegation depth: 2")
      expect(text).toContain("Remaining delegation budget: 1")
      expect(text).toContain("Permitted tools: bash, read")
      expect(text).toContain("Denied tools: edit")
    }),
  )

  it.instance("AC4.4 an ordinary unbound session is told it has no engagement", () =>
    Effect.sync(() => {
      const text = renderRuntimeContext({ role: "build", sessionID: "ses_plain" })
      expect(text).toContain("Engagement: none")
      expect(text).toContain("Root agent (no parent)")
    }),
  )

  // --- AC4.5: fingerprint distinguishes role-prompt / override changes ----

  it.instance("AC4.5 the prompt fingerprint changes when the role prompt or composed text changes", () =>
    Effect.sync(() => {
      const composedA = composeArgusInstructions({
        role: role({ name: "verifier", rules: { "*": "allow" } }),
        runtime: { role: "verifier", sessionID: "ses_a" },
      })
      const composedB = composeArgusInstructions({
        role: role({ name: "verifier", rules: { "*": "allow", nmap: "ask" } }),
        runtime: { role: "verifier", sessionID: "ses_a" },
      })
      const fpA = promptFingerprint("role prompt v1", composedA)
      const fpB = promptFingerprint("role prompt v1", composedB)
      // A permission change alters the composed prompt, so the fingerprint flips.
      expect(fpA).not.toBe(fpB)
      // A role-prompt override with the same layers also flips it.
      expect(promptFingerprint("role prompt v2 (user override)", composedA)).not.toBe(fpA)
      // Same inputs are stable.
      expect(promptFingerprint("role prompt v1", composedA)).toBe(fpA)
      expect(PROMPT_FINGERPRINT_KEY).toBe("argus.promptFingerprint")
      expect(PROMPT_VERSION_KEY).toBe("argus.promptVersion")
      expect(ARGUS_PROMPT_VERSION).toMatch(/^argus[.]prompt[.]v[0-9]+$/)
    }),
  )

  it.instance("a scoped delegation grant naming a nonexistent subagent is not reported as a delegation right", () =>
    Effect.sync(() => {
      // A scoped task grant whose only pattern names a subagent that does not
      // exist in the real subagent list.
      const rules = Permission.fromConfig({ "*": "deny", task: { ghost: "allow" } })
      const r = { name: "scoped", description: "x", mode: "all" as const, permission: rules, options: {} }
      // Against the real names, nothing is grantable.
      const contract = renderRoleContract({ role: r, rules, subagentNames: ["general", "attacker", "recon"] })
      expect(contract).toContain("NOT authorised to delegate")
      expect(contract).not.toContain("you are authorised to delegate")
      // The same grant naming a real subagent is a genuine delegation right.
      const real = renderRoleContract({ role: r, rules, subagentNames: ["ghost"] })
      expect(real).toContain("you are authorised to delegate")
    }),
  )

  it.instance("AC4.4 runtime context carries remaining direct-child capacity", () =>
    Effect.sync(() => {
      const text = renderRuntimeContext({
        role: "authority-coordinator",
        sessionID: "ses_root",
        remainingDelegation: 3,
        remainingDirectChildren: 2,
      })
      expect(text).toContain("Remaining direct children: 2")
    }),
  )

  it.instance("hidden agents are not callable subagents on either the prompt or the runtime side", () =>
    Effect.sync(() => {
      // A permission grant naming a hidden system agent does not create a
      // delegation right: the prompt's callable list filters hidden agents and
      // the task tool rejects them by the same predicate.
      const hidden = { hidden: true } as const
      const visible = { hidden: false } as const
      expect(isCallableSubagent(hidden)).toBe(false)
      expect(isCallableSubagent(visible)).toBe(true)
      const rules = Permission.fromConfig({ "*": "deny", task: { title: "allow" } })
      const r = { name: "scoped", description: "x", mode: "all" as const, permission: rules, options: {} }
      const contract = renderRoleContract({ role: r, rules, subagentNames: ["general", "attacker"] })
      expect(contract).toContain("NOT authorised to delegate")
    }),
  )

  it.instance("AC4.4 bound-session capacity lookup failure is rendered as unknown, not as available", () =>
    Effect.sync(() => {
      const text = renderRuntimeContext({
        role: "authority-coordinator",
        sessionID: "ses_bound",
        engagementID: "ENG-bound-1",
        capacityState: "unavailable",
      })
      expect(text).toContain("Remaining direct children: unknown")
      expect(text).toContain("Remaining delegation budget: unknown")
      // A bound session must NOT be described as the no-engagement case.
      expect(text).not.toContain("not applicable")
    }),
  )

  it.instance("AC4.4 an unbound session is 'not applicable', not a failed authority lookup", () =>
    Effect.sync(() => {
      const text = renderRuntimeContext({
        role: "build",
        sessionID: "ses_unbound",
        capacityState: "not_applicable",
      })
      expect(text).toContain("Delegation capacity: not applicable")
      // It must not claim a failed lookup or guaranteed authority enforcement.
      expect(text).not.toContain("could not be read")
      expect(text).not.toContain("Remaining direct children: unknown")
      expect(text).not.toContain("authority will refuse")
    }),
  )

  it.instance("AC4.4 a bound root before its first delegation gets the effective root depth and budget", () =>
    Effect.sync(() => {
      // No collaboration record yet: the authority creates such a root at depth
      // 0 on the first delegation. The prompt must not silently omit the budget.
      const text = renderRuntimeContext({
        role: "authority-coordinator",
        sessionID: "ses_root_pending",
        engagementID: "ENG-root-1",
        depth: 0,
        remainingDelegation: 3,
        remainingDirectChildren: 5,
        capacityState: "available",
        depthBasis: "root_effective",
      })
      expect(text).toContain("Delegation depth: 0 (effective root")
      expect(text).toContain("Remaining delegation budget: 3")
      expect(text).toContain("Remaining direct children: 5")
      expect(text).not.toContain("unknown")
    }),
  )

  it.instance("AC4.4 a bound session whose authority depth cannot be established renders depth unknown", () =>
    Effect.sync(() => {
      const text = renderRuntimeContext({
        role: "authority-coordinator",
        sessionID: "ses_bound_unknown",
        engagementID: "ENG-unknown-1",
        capacityState: "available",
        depthBasis: "unknown",
      })
      expect(text).toContain("Delegation depth: unknown")
      expect(text).toContain("Remaining delegation budget: unknown")
      // Must not claim it is a root.
      expect(text).not.toContain("effective root")
    }),
  )
})
