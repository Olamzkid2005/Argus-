import { PermissionV1 } from "@opencode-ai/core/v1/permission"
import { declaredRolePermission } from "./agent"
import type { Agent } from "./agent"

/**
 * Whether the child ROLE itself declares a grant that should survive a parent
 * restriction.
 *
 * Only rules the child's own role declares count: its security role,
 * built-in role, or configured agent permission. The rules every agent
 * inherits from the built-in defaults (`"*": "allow"`, `read: "allow"`, ...)
 * and the global user policy do not count. Otherwise `general`, whose only
 * own rule is `todowrite: deny`, would look "explicitly granted" and a
 * restricted coordinator's `"*": "deny"` would be discarded, letting the
 * child keep its default `"*": "allow"`. (#26700)
 *
 * A pattern-scoped parent restriction is never exempt: a child role's
 * broader allow for the same tool must not cancel a narrower parent policy
 * (for example a parent that denies `bash: "git push *"`). Only a parent
 * restriction on the whole tool (`pattern: "*"`) yields to the child role's
 * own declared grant.
 */
function childExplicitlyGrants(roleRules: PermissionV1.Ruleset, restriction: PermissionV1.Rule): boolean {
  if (restriction.pattern !== "*") return false
  // External-directory rules are path ceilings, not tool grants.
  const isToolGrant = (rule: PermissionV1.Rule) => rule.action === "allow" && rule.permission !== "external_directory"
  if (restriction.permission === "*") {
    return roleRules.some(isToolGrant)
  }
  return roleRules.some(
    (rule) => isToolGrant(rule) && (rule.permission === restriction.permission || rule.permission === "*"),
  )
}

/**
 * Build the `permission` ruleset for a subagent's session when it's spawned
 * via the task tool. Combines:
 *
 * 1. The parent **agent's** `deny` and `ask` rules, with their patterns —
 *    Plan Mode's file-edit restriction and any other parent role restriction
 *    live on the agent ruleset, not on the session, so a subagent that only
 *    inherited the parent SESSION's permission would silently bypass them.
 *    (#26514) A whole-tool restriction the child ROLE explicitly grants for
 *    itself is not forwarded, so a coordinator's own tool belt does not erase
 *    a specialist child's declared permissions. (#26700) The built-in
 *    defaults every agent inherits are not a role declaration, and a
 *    pattern-scoped restriction is always forwarded.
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
  const parentAgentRestrictions =
    input.parentAgent?.permission.filter(
      (rule) =>
        (rule.action === "deny" || rule.action === "ask") && !childExplicitlyGrants(roleRules, rule),
    ) ?? []
  return [
    ...parentAgentRestrictions,
    ...input.parentSessionPermission.filter(
      (rule) => rule.permission === "external_directory" || rule.action === "deny" || rule.action === "ask",
    ),
    ...(canTodo ? [] : [{ permission: "todowrite" as const, pattern: "*" as const, action: "deny" as const }]),
    ...(canTask ? [] : [{ permission: "task" as const, pattern: "*" as const, action: "deny" as const }]),
  ]
}
