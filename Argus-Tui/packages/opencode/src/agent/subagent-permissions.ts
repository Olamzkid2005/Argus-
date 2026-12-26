import { PermissionV1 } from "@opencode-ai/core/v1/permission"
import { Permission } from "@/permission"
import { declaredRolePermission } from "./agent"
import type { Agent } from "./agent"

/**
 * Whether the child ROLE resolves a whole tool to allow (or, for `"*"`,
 * everything to allow). A pattern-scoped allow such as `bash: { "git *":
 * "allow" }` does not count: `Permission.evaluate("bash", "*", roleRules)`
 * falls through to the default `ask`, not allow.
 */
function roleAllowsWholeTool(roleRules: PermissionV1.Ruleset, permission: string): boolean {
  if (permission === "external_directory") return false
  return Permission.evaluate(permission, "*", roleRules).action === "allow"
}

/**
 * Whether a parent restriction yields to the child ROLE.
 *
 * - Only rules the child's own role declares count: its security role,
 *   built-in role, or configured agent permission. The rules every agent
 *   inherits from the built-in defaults (`"*": "allow"`, `read: "allow"`, ...)
 *   and the global user policy do not count. (#26700)
 * - A pattern-scoped parent restriction is never exempt: a child role's
 *   broader allow for the same tool must not cancel a narrower parent policy
 *   (for example a parent that denies `bash: "git push *"`).
 * - A parent whole-tool restriction (`pattern: "*"`), including `"*": "deny"`,
 *   yields only when the role itself resolves that whole tool (or `"*"`) to
 *   allow. A single named grant does not drop a parent wildcard deny, and a
 *   pattern-scoped role grant does not drop a parent whole-tool deny; in
 *   both cases the role's effective pattern grant is restated after the
 *   forwarded restriction instead (`effectiveRoleGrants`).
 */
function childExplicitlyGrants(roleRules: PermissionV1.Ruleset, restriction: PermissionV1.Rule): boolean {
  if (restriction.pattern !== "*") return false
  if (restriction.permission === "*") {
    return Permission.evaluate("*", "*", roleRules).action === "allow"
  }
  return roleAllowsWholeTool(roleRules, restriction.permission)
}

/**
 * The child ROLE's effective grants: allow rules whose `(permission,
 * pattern)` still resolves to allow against the role's own ordered ruleset.
 *
 * A later role-level deny or ask cancels an earlier allow. This matters
 * because `agent.ts` appends configured agent permissions after the built-in
 * role permissions: a configured `bash: "deny"` on `vuln-scan` overrides the
 * role's built-in `bash: "allow"`, so bash is not a grant.
 *
 * `"*"` and `external_directory` are not tool grants and are never restated.
 */
function effectiveRoleGrants(roleRules: PermissionV1.Ruleset): PermissionV1.Ruleset {
  const seen = new Set<string>()
  const grants: PermissionV1.Rule[] = []
  for (const rule of roleRules) {
    if (rule.action !== "allow") continue
    if (rule.permission === "*" || rule.permission === "external_directory") continue
    if (Permission.evaluate(rule.permission, rule.pattern, roleRules).action !== "allow") continue
    const key = `${rule.permission}\u0000${rule.pattern}`
    if (seen.has(key)) continue
    seen.add(key)
    grants.push(rule)
  }
  return grants
}

/**
 * Build the `permission` ruleset for a subagent's session when it's spawned
 * via the task tool. Combines:
 *
 * 1. The parent **agent's** `deny` and `ask` rules, with their patterns —
 *    Plan Mode's file-edit restriction and any other parent role restriction
 *    live on the agent ruleset, not on the session, so a subagent that only
 *    inherited the parent SESSION's permission would silently bypass them.
 *    (#26514) A whole-tool restriction the child ROLE itself resolves to
 *    allow is not forwarded, so a coordinator's own tool belt does not erase
 *    a specialist child's declared permissions. (#26700) The built-in
 *    defaults every agent inherits are not a role declaration, and a
 *    pattern-scoped restriction is always forwarded.
 *    A forwarded parent whole-tool restriction (`"*": "deny"`, `bash: "deny"`,
 *    ...) is followed by the child role's effective grants, each with its own
 *    pattern. Those grants survive individually — a pattern-scoped grant
 *    keeps its pattern and never becomes a whole-tool grant — while every
 *    other tool (including the inherited `"*": "allow"` default) stays
 *    denied. Pattern-scoped parent restrictions come after them, so a
 *    narrower parent policy still wins.
 * 2. The parent **session's** `deny` and `ask` rules and external_directory
 *    rules — these are the user's ceiling and are always forwarded. The
 *    session ruleset is merged after the child role's ruleset
 *    (`merge(agent.permission, session.permission)`), and `evaluate` resolves
 *    with `findLast`, so these restrictions win over a broader child role.
 * 3. Default `todowrite` and `task` denies if the subagent's own ruleset
 *    doesn't already permit them.
 */
export function deriveSubagentSessionPermission(input: {
  parentSessionPermission: PermissionV1.Ruleset
  parentAgent: Agent.Info | undefined
  subagent: Agent.Info
}): PermissionV1.Ruleset {
  const canTask = input.subagent.permission.some((rule) => rule.permission === "task")
  const canTodo = input.subagent.permission.some((rule) => rule.permission === "todowrite")
  // Agents built by the Agent layer carry their role-declared rules; a
  // manually constructed Agent.Info (no recorded role rules) falls back to its
  // whole ruleset, which is already role-only in that case.
  const roleRules = declaredRolePermission(input.subagent) ?? input.subagent.permission
  const parentRestrictions =
    input.parentAgent?.permission.filter((rule) => rule.action === "deny" || rule.action === "ask") ?? []
  const forwarded = parentRestrictions.filter((rule) => !childExplicitlyGrants(roleRules, rule))
  const wholeTool = forwarded.filter((rule) => rule.pattern === "*")
  const patternScoped = forwarded.filter((rule) => rule.pattern !== "*")
  // Restate only the role's effective grants that a forwarded parent
  // whole-tool restriction would otherwise shadow (`*` or the same tool
  // name). Each keeps its own pattern, so only what the role actually
  // declares survives, and a later role deny/ask is respected.
  const declaredGrants = effectiveRoleGrants(roleRules).filter((grant) =>
    wholeTool.some((rule) => rule.permission === "*" || rule.permission === grant.permission),
  )
  return [
    ...wholeTool,
    ...declaredGrants,
    ...patternScoped,
    ...input.parentSessionPermission.filter(
      (rule) => rule.permission === "external_directory" || rule.action === "deny" || rule.action === "ask",
    ),
    ...(canTodo ? [] : [{ permission: "todowrite" as const, pattern: "*" as const, action: "deny" as const }]),
    ...(canTask ? [] : [{ permission: "task" as const, pattern: "*" as const, action: "deny" as const }]),
  ]
}
