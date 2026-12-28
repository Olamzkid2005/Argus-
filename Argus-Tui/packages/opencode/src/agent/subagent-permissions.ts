import { PermissionV1 } from "@opencode-ai/core/v1/permission"
import { Permission } from "@/permission"
import { Wildcard } from "@opencode-ai/core/util/wildcard"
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
 *   forwarded restriction instead (`roleRestatements`).
 */
function childExplicitlyGrants(roleRules: PermissionV1.Ruleset, restriction: PermissionV1.Rule): boolean {
  if (restriction.pattern !== "*") return false
  if (restriction.permission === "*") {
    return Permission.evaluate("*", "*", roleRules).action === "allow"
  }
  return roleAllowsWholeTool(roleRules, restriction.permission)
}

/** Whether a role rule's permission key can match `tool` (exact or wildcard). */
function permissionMatches(tool: string, permission: string): boolean {
  if (permission === "external_directory") return false
  return Wildcard.match(tool, permission)
}

/** True when a permission name contains a glob wildcard. */
function hasWildcard(value: string): boolean {
  return value.includes("*") || value.includes("?")
}

/**
 * Whether two permission patterns can match at least one common tool name.
 * Concrete names use the evaluator's own `Wildcard.match`; two glob patterns
 * (for example `b?sh` and `ba*`) are checked for intersection so overlapping
 * wildcard permission names keep their order instead of being replayed
 * independently.
 */
function permissionOverlaps(target: string, permission: string): boolean {
  if (target === "external_directory" || permission === "external_directory") return false
  if (!hasWildcard(target)) return Wildcard.match(target, permission)
  if (!hasWildcard(permission)) return Wildcard.match(permission, target)
  return globsIntersect(target, permission)
}

/** True when there is a string matched by both glob patterns (`*`, `?`). */
function globsIntersect(a: string, b: string): boolean {
  const seen = new Set<number>()
  const width = b.length + 1
  const onlyStars = (value: string) => {
    for (const ch of value) {
      if (ch !== "*") return false
    }
    return true
  }
  const walk = (i: number, j: number): boolean => {
    if (i === a.length && j === b.length) return true
    if (i === a.length) return onlyStars(b.slice(j))
    if (j === b.length) return onlyStars(a.slice(i))
    const key = i * width + j
    if (seen.has(key)) return false
    seen.add(key)
    const ca = a[i]
    const cb = b[j]
    if (ca === "*" || cb === "*") {
      // A star matches zero characters on its side, or consumes one character
      // from the other side.
      if (ca === "*" && walk(i + 1, j)) return true
      if (cb === "*" && walk(i, j + 1)) return true
      if (ca === "*" && walk(i, j + 1)) return true
      if (cb === "*" && walk(i + 1, j)) return true
      return false
    }
    if (ca !== cb && ca !== "?" && cb !== "?") return false
    return walk(i + 1, j + 1)
  }
  return walk(0, 0)
}

/**
 * The child ROLE's rules that must be replayed after a forwarded parent
 * whole-tool restriction, in the role's original order and precedence.
 *
 * Only tools covered by a forwarded whole-tool restriction are restated. For
 * each affected tool with a role-level allow, the role's rules that can match
 * that tool (exact permission, wildcard permission name such as `ba*`, and
 * wildcard `*` rules) are replayed in order. An allow keeps its pattern, and
 * a later role deny or ask for a narrower pattern still shadows it:
 * `bash: { "git *": "allow", "git push *": "deny" }` restates both rules,
 * so `git status` stays allowed while `git push origin` stays denied.
 * Evaluating each allow's own pattern string is not enough: the literal
 * `"git *"` does not match the `"git push *"` deny, yet that deny must still
 * bound the restated allow.
 *
 * A rule with a wildcard permission name (`ba*`) matches the affected tool
 * through `Wildcard.match`, exactly as `Permission.evaluate` does, and is
 * replayed scoped to that tool so it keeps precedence without widening to
 * unrelated tools that the pattern also matches.
 *
 * The replay walks the role rules once in their original order and emits each
 * rule's scoped form for every affected target. Duplicate restated rules
 * collapse to their last occurrence in place, never by moving the surviving
 * rule to the end. This keeps the role's global relative precedence: replaying
 * target by target and re-appending duplicates could move an earlier allow
 * past a later deny that overlaps the same concrete tool.
 *
 * A tool with no role allow rule gets no restatement, so the parent
 * whole-tool restriction stays in force. Wildcard `*` allow rules are not
 * replayed: a role that resolves `*` to allow already exempts the parent
 * restriction (`childExplicitlyGrants`), and replaying it would widen past the
 * affected tools. Wildcard deny/ask rules are replayed scoped to the affected
 * tool so they cannot change an unaffected tool. `external_directory` rules
 * are path ceilings, not tool grants.
 */
function roleRestatements(roleRules: PermissionV1.Ruleset, wholeTool: PermissionV1.Ruleset): PermissionV1.Ruleset {
  const restrictions = wholeTool.filter((rule) => rule.permission !== "external_directory")
  if (restrictions.length === 0) return []
  const roleAllows = roleRules.filter(
    (rule) => rule.action === "allow" && rule.permission !== "*" && rule.permission !== "external_directory",
  )

  const targets = new Set<string>()
  for (const restriction of restrictions) {
    if (restriction.permission === "*") {
      for (const allow of roleAllows) targets.add(allow.permission)
    } else if (hasWildcard(restriction.permission)) {
      for (const allow of roleAllows) {
        if (permissionOverlaps(restriction.permission, allow.permission)) targets.add(allow.permission)
      }
    } else if (roleAllows.some((allow) => permissionOverlaps(restriction.permission, allow.permission))) {
      targets.add(restriction.permission)
    }
  }

  const allowedTargets = new Set<string>()
  for (const target of targets) {
    const allowed = roleRules.some(
      (rule) =>
        rule.action === "allow" &&
        rule.permission !== "*" &&
        rule.permission !== "external_directory" &&
        permissionOverlaps(target, rule.permission),
    )
    if (allowed) allowedTargets.add(target)
  }

  const restated: PermissionV1.Rule[] = []
  for (const rule of roleRules) {
    if (rule.permission === "external_directory") continue
    if (rule.permission === "*" && rule.action === "allow") continue
    for (const target of targets) {
      if (!allowedTargets.has(target)) continue
      if (rule.permission === "*") {
        // Global deny/ask rules keep their precedence for this tool only.
        restated.push({ permission: target, pattern: rule.pattern, action: rule.action })
        continue
      }
      if (!permissionOverlaps(target, rule.permission)) continue
      // A concrete affected tool gets every overlapping role rule scoped to
      // it. For a wildcard target keep the rule's own permission pattern so
      // an overlapping wildcard (e.g. `ba*` vs `b?sh`) never widens to tool
      // names it did not originally match.
      const concrete = !hasWildcard(target)
      restated.push(concrete ? { permission: target, pattern: rule.pattern, action: rule.action } : rule)
    }
  }
  // Collapse duplicate restated rules to their last occurrence without moving
  // them. `Permission.evaluate` resolves with findLast, but the surviving rule
  // must keep its place in the role's original rule order relative to every
  // other distinct rule that can match the same concrete permission key.
  const keyOf = (rule: PermissionV1.Rule) => `${rule.permission}\u0000${rule.pattern}\u0000${rule.action}`
  const lastByKey = new Map<string, number>()
  restated.forEach((rule, index) => lastByKey.set(keyOf(rule), index))
  return restated.filter((rule, index) => lastByKey.get(keyOf(rule)) === index)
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
 *    ...) is followed by the child role's own rules for the affected tools,
 *    replayed in their original order and precedence (`roleRestatements`).
 *    Each pattern grant keeps its pattern and never becomes a whole-tool
 *    grant, while a later role deny or ask for a narrower pattern still
 *    shadows an earlier allow. Every other tool (including the inherited
 *    `"*": "allow"` default) stays denied. Pattern-scoped parent restrictions
 *    come after them, so a narrower parent policy still wins.
 * 2. The parent **session's** `deny` and `ask` rules and external_directory
 *    rules — these are the user's ceiling and are always forwarded. The
 *    session ruleset is merged after the child role's ruleset
 *    (`merge(agent.permission, session.permission)`), and `evaluate` resolves
 *    with `findLast`, so these restrictions win over a broader child role.
 * 3. Default `todowrite` and `task` denies if the subagent's own ruleset
 *    doesn't already permit them.
 */
/**
 * Whether a subagent role's own ruleset grants delegation, evaluated with the
 * permission evaluator's own precedence (findLast — the last matching rule
 * wins), NOT by scanning for any non-deny `task` rule: `[task allow, * deny]`
 * resolves to deny and must not count as a grant.
 *
 * It requires an explicit `task` rule as well, because that is the runtime's
 * real admission rule: `deriveSubagentSessionPermission` appends an explicit
 * `task: deny` to a child session unless the role names `task` itself. So this
 * predicate returns true exactly when the derived child ruleset will not carry
 * a delegation deny — the prompt and the enforcement read the same decision.
 */
export function subagentMayDelegate(
  role: { permission: readonly PermissionV1.Rule[] },
  /**
   * The real subagent names the runtime can spawn. When supplied, a
   * pattern-scoped `task` grant only counts if at least one of those names
   * actually resolves to allow — a scoped grant naming a nonexistent target
   * (no such subagent) must not be reported as a delegation right.
   */
  subagentNames?: readonly string[],
): boolean {
  const declaredPatterns = role.permission
    .filter((rule) => rule.permission === "task")
    .map((rule) => rule.pattern)
  if (declaredPatterns.length === 0) return false
  // With the real subagent names, test the evaluator the way the runtime asks
  // for permission (`patterns: [subagentType]`): a scoped grant naming a
  // subagent that does not exist grants nothing.
  if (subagentNames !== undefined) {
    return subagentNames.some(
      (name) => Permission.evaluate("task", name, role.permission).action === "allow",
    )
  }
  // No name list: fall back to the declared patterns themselves, under the
  // evaluator's precedence (a later `*: deny` shadows an earlier `task: allow`).
  return declaredPatterns.some(
    (pattern) => Permission.evaluate("task", pattern, role.permission).action === "allow",
  )
}

export function deriveSubagentSessionPermission(input: {
  parentSessionPermission: PermissionV1.Ruleset
  parentAgent: Agent.Info | undefined
  subagent: Agent.Info
}): PermissionV1.Ruleset {
  const canTask = subagentMayDelegate(input.subagent)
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
  // Replay the child role's own ordered rules for the tools a forwarded
  // parent whole-tool restriction would otherwise shadow. The replay keeps
  // the role's original precedence, so a later narrower deny or ask still
  // bounds an earlier broader allow.
  const restatedRoleRules = roleRestatements(roleRules, wholeTool)
  return [
    ...wholeTool,
    ...restatedRoleRules,
    ...patternScoped,
    ...input.parentSessionPermission.filter(
      (rule) => rule.permission === "external_directory" || rule.action === "deny" || rule.action === "ask",
    ),
    ...(canTodo ? [] : [{ permission: "todowrite" as const, pattern: "*" as const, action: "deny" as const }]),
    ...(canTask ? [] : [{ permission: "task" as const, pattern: "*" as const, action: "deny" as const }]),
  ]
}
