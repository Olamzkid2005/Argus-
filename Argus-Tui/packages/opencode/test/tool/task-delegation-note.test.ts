import { describe, expect, test } from "bun:test"
import { PermissionV1 } from "@opencode-ai/core/v1/permission"
import { effectiveCanDelegate, effectiveToolAuthorization } from "../../src/tool/task"

type Rule = PermissionV1.Rule

/**
 * Milestone 2 corrective regressions (F3, F5).
 *
 * Both helpers must read the child's COMPLETE effective permission set: the
 * child role's own rules, then the derived session restrictions. The runtime
 * evaluates `merge(agent.permission, session.permission)` with `findLast`, so
 * a role rule that denies `task` must not be reported as "may delegate", and
 * the persisted tool grant must not be wider than the role allows.
 */

const allowAll: Rule[] = [{ permission: "*", pattern: "*", action: "allow" }]
const denyTask: Rule[] = [
  { permission: "*", pattern: "*", action: "allow" },
  { permission: "task", pattern: "*", action: "deny" },
]

describe("F5 effectiveCanDelegate uses the full effective ruleset", () => {
  test("a role that explicitly denies task is not told it may delegate", () => {
    // The derived ruleset adds no task rule here (the role already has one),
    // so the old derived-only evaluation fell through to the default `ask`
    // and reported "may delegate". The role deny must win.
    expect(effectiveCanDelegate(denyTask, [], {})).toBe(false)
  })

  test("a role that grants task may delegate", () => {
    expect(effectiveCanDelegate(allowAll, [], {})).toBe(true)
  })

  test("a per-prompt task:false toggle still wins over a role grant", () => {
    expect(effectiveCanDelegate(allowAll, [], { task: false })).toBe(false)
  })

  test("derived parent denies still win over a role grant", () => {
    const derived: Rule[] = [{ permission: "task", pattern: "*", action: "deny" }]
    expect(effectiveCanDelegate(allowAll, derived, {})).toBe(false)
  })
})

describe("F3 effectiveToolAuthorization reflects the effective ruleset", () => {
  test("an unrestricted role grant collapses to *", () => {
    // even with a derived default task deny, which is not an allow
    const derived: Rule[] = [{ permission: "todowrite", pattern: "*", action: "deny" }]
    expect(effectiveToolAuthorization(allowAll, derived)).toEqual(["*"])
  })

  test("scoped allows are listed and pattern-scoped allows are not widened", () => {
    const roleRules: Rule[] = [
      { permission: "httpx", pattern: "*", action: "allow" },
      { permission: "nuclei", pattern: "*", action: "allow" },
      { permission: "bash", pattern: "git *", action: "allow" },
      { permission: "sqlmap", pattern: "*", action: "deny" },
    ]
    expect(effectiveToolAuthorization(roleRules, [])).toEqual(["httpx", "nuclei"])
  })

  test("a role with no allow rules yields no grant (never a wildcard)", () => {
    const roleRules: Rule[] = [{ permission: "*", pattern: "*", action: "ask" }]
    expect(effectiveToolAuthorization(roleRules, [])).toEqual([])
  })

  test("a wildcard allow overridden by a later wildcard deny is not unrestricted", () => {
    // The real ruleset shape: `defaults` allows `*`, then the role denies `*`
    // and names the tools it keeps. The earlier default allow must not turn
    // the grant back into `["*"]`.
    const roleRules: Rule[] = [
      { permission: "*", pattern: "*", action: "allow" },
      { permission: "*", pattern: "*", action: "deny" },
      { permission: "httpx", pattern: "*", action: "allow" },
    ]
    expect(effectiveToolAuthorization(roleRules, [])).toEqual(["httpx"])
  })
})
