import { PermissionV1 } from "@opencode-ai/core/v1/permission"
import type { Agent } from "./agent"

/**
 * Whether the child role declares its own grant for a restricted tool.
 *
 * A named `allow` is an explicit role grant. The implicit `"*": "allow"`
 * default is not: otherwise every child would look explicitly granted and no
 * parent restriction could ever be forwarded. When the child role does grant
 * a tool, that role's own rules govern it, so a coordinator's self-restriction
 * (`"*": "deny"`, or a delegation allowlist) does not erase the child's
 * declared permissions. (#26700)
 */
function childExplicitlyGrants(child: Agent.Info, restriction: PermissionV1.Rule): boolean {
  return child.permission.some((rule) => {
    if (rule.action !== "allow") return false
    if (rule.permission === "*") return false
    return restriction.permission === "*" || rule.permission === restriction.permission
  })
}

/**
 * Build the `permission` ruleset for a subagent's session when it's spawned
 * via the task tool. Combines:
 *
 * 1. The parent **agent's** `deny` and `ask` rules, with their patterns —
 *    Plan Mode's file-edit restriction and any other parent role restriction
 *    live on the agent ruleset, not on the session, so a subagent that only
 *    inherited the parent SESSION's permission would silently bypass them.
 *    (#26514) A restriction the child role explicitly grants for itself is
 *    not forwarded, so a coordinator's own tool belt does not erase a
 *    specialist child's declared permissions. (#26700)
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
  const parentAgentRestrictions =
    input.parentAgent?.permission.filter(
      (rule) =>
        (rule.action === "deny" || rule.action === "ask") && !childExplicitlyGrants(input.subagent, rule),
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
