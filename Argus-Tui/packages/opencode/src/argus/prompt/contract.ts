/**
 * Layered Argus agent instruction architecture (programme Part 3 / Milestone 4).
 *
 * Layer 1 — Argus Core Instructions: one shared block, never duplicated per
 *   role. Establishes identity, engagement boundaries, scope, evidence,
 *   safety, collaboration expectations, delegation boundaries, failure
 *   reporting, observability and truthful reporting.
 * Layer 2 — Role contract: derived per agent from the role's *effective*
 *   permissions (not from a hand-written list) plus its mission line. Says
 *   explicitly what the role may and may not do, including delegation.
 * Layer 3 — Runtime context: session, engagement, target, parent, role,
 *   delegation depth, permitted tools. Supplied per execution, never cached.
 * Layer 4 — Delegated task instructions: owned by the task tool (objective,
 *   constraints, completion condition); not composed here.
 *
 * The layer version is stamped so an operator can tell which composition an
 * execution used (AC4.5).
 */
import { createHash } from "node:crypto"
import type { PermissionV1 } from "@opencode-ai/core/v1/permission"
import type { Agent } from "../../agent/agent"
import { subagentMayDelegate } from "../../agent/subagent-permissions"
import { Permission } from "../../permission"
import { REGISTRY_TOOL_SPECS } from "../../tool/argus-tools.specs.generated"

/** Bumped when any layer's wording changes, so stale prompts are detectable. */
export const ARGUS_PROMPT_VERSION = "argus.prompt.v1"

/** Session metadata key that records which composition version a session used. */
export const PROMPT_VERSION_KEY = "argus.promptVersion"

/** Session metadata key that records a content fingerprint of the composed prompt. */
export const PROMPT_FINGERPRINT_KEY = "argus.promptFingerprint"

/** Session metadata key that records the capability snapshot used for a turn. */
export const CAPABILITY_SNAPSHOT_KEY = "argus.capabilitySnapshot"

/**
 * Content identity of the actual prompt text (the role's own prompt plus the
 * composed layers), so a change to a role prompt or a user-level override is
 * distinguishable in the recorded audit metadata — a manually bumped global
 * version alone cannot tell them apart (AC4.5).
 */
export function promptFingerprint(rolePrompt: string, composed: string): string {
  const hash = createHash("sha256").update(rolePrompt).update("\n\u0000\n").update(composed).digest("hex")
  return hash.slice(0, 16)
}

function toolCount(role: Agent.Info): number {
  return REGISTRY_TOOL_SPECS.filter((spec) => {
    if (spec.commandOnly) return false
    return Permission.evaluate(spec.id, "*", role.permission).action !== "deny"
  }).length
}

/** Layer 1 — shared by every Argus agent. Kept short; no role policy here. */
export const ARGUS_CORE_INSTRUCTIONS = [
  "## Argus core instructions",
  "You are an agent inside Argus, an engagement-aware security assessment platform built on an AI agent harness.",
  "Engagement boundaries: every security action must stay inside the authorised engagement scope. If a target, host, path or credential is not in scope, say so and stop; do not probe it. Scope comes from the engagement, never from a hunch.",
  "Authorization and safety: only act on targets the engagement authorises. Do not attempt destructive, denial-of-service or out-of-scope actions unless the engagement explicitly allows them. Never fabricate tool availability, execution results, findings or evidence — if a tool is denied, unavailable or errored, report that plainly.",
  "Evidence: every finding needs an evidence artefact (request/response, command output, screenshot path) and provenance. Never mark something confirmed without evidence you actually observed.",
  "Collaboration: use the shared collaboration tool (`argus-collaboration`) to publish discoveries, query peers' discoveries, message related agents and request verification. Discoveries are planning data, not confirmed findings, and never authorise out-of-scope actions.",
  "Delegation: you may delegate only if your effective permissions grant the task tool. When you can, delegate bounded tasks and supervise them; when you cannot, do the work directly and say so.",
  "Capability discovery: call `argus-capabilities` before claiming a tool is available, missing or denied. The runtime decides what you can run; a tool shown as denied, unavailable, disabled or requiring approval cannot be used without approval.",
  "Failure reporting: call `argus-repair` with action=\"report\" to publish the complete failure report (component, tool, agent, error, input/output, reproduction steps, expected vs actual, logs, source location, blocking flag; secrets are redacted). Distinguish a target/security result (for example a 403, rejected credentials, no finding) from a genuine Argus defect; do not call a security outcome a bug, and do not hide a real defect. Call action=\"status\" to read repair verdicts and the unmerged handover; only the user approves integration.",
  "Observability: log what you did, what produced it and what it means, so the execution can be reconstructed afterwards. Do not silently swallow errors. Use `argus-history` to inspect persisted engagement/session history (sessions, agents, tasks, tool calls, evidence, skills, capability snapshots, repairs) and export a redacted copy.",
  "Truthful reporting: never claim a step, test or check passed unless you observed it pass. Prefer 'not verified' over a confident guess.",
].join("\n")

/** The effective permission verdict for one tool, resolved with the evaluator. */
export type EffectiveAction = "allow" | "ask" | "deny"

export interface EffectiveSurface {
  /** Whole-tool verdict for each capability the contract mentions. */
  delegate: EffectiveAction
  todo: EffectiveAction
  collaboration: EffectiveAction
  intelligence: EffectiveAction
  repair: EffectiveAction
  history: EffectiveAction
  /** Tool ids resolved from the registry against this ruleset. */
  permitted: string[]
  approval: string[]
  denied: string[]
}

/**
 * Resolve the effective permission surface from one ruleset, using the same
 * evaluator the runtime enforces with (findLast precedence). Every statement
 * the contract makes about a permission is read from this, never from a
 * parallel approximation.
 */
export function effectiveSurface(
  rules: readonly PermissionV1.Rule[],
  extraTools: readonly string[] = [],
): EffectiveSurface {
  const action = (tool: string): EffectiveAction => Permission.evaluate(tool, "*", rules).action as EffectiveAction
  const permitted: string[] = []
  const approval: string[] = []
  const denied: string[] = []
  // Registry tools plus the builtins the model can actually call (bash, read,
  // edit, ...). A session-level deny on a builtin must show in the contract's
  // permitted/denied lists, not only in the capability surface.
  const ids = new Set<string>(extraTools)
  for (const spec of REGISTRY_TOOL_SPECS) {
    if (spec.commandOnly) continue
    ids.add(spec.id)
  }
  for (const toolId of ids) {
    const verdict = action(toolId)
    if (verdict === "allow") permitted.push(toolId)
    else if (verdict === "ask") approval.push(toolId)
    else denied.push(toolId)
  }
  return {
    delegate: action("task"),
    todo: action("todowrite"),
    collaboration: action("argus-collaboration"),
    intelligence: action("argus-intelligence"),
    repair: action("argus-repair"),
    history: action("argus-history"),
    permitted,
    approval,
    denied,
  }
}

function describe(action: EffectiveAction, what: string): string {
  if (action === "allow") return what
  if (action === "ask") return `${what} — requires your approval for each use`
  return `NOT available: ${what.replace(/^you may /, "you may not ")}`
}

/**
 * Layer 2 — a role contract built from the role's *effective* permission ruleset
 * (the role's rules plus any session/parent rules), so the prompt cannot drift
 * from what the runtime actually enforces (AC4.3). `allow`, `ask` and `deny` are
 * stated distinctly; an `ask` permission is never described as unconditional.
 */
export function renderRoleContract(input: {
  role: Agent.Info
  rules?: readonly PermissionV1.Rule[]
  /** Real callable subagent names; a scoped grant must name one of these. */
  subagentNames?: readonly string[]
}): string {
  const rules = input.rules ?? input.role.permission
  const surface = effectiveSurface(rules)
  // Delegation is additionally bounded by the runtime admission rule: only a
  // role that names `task` itself escapes the derived `task: deny`. When the
  // real subagent names are supplied, a scoped grant must name one that exists.
  const mayDelegate = subagentMayDelegate({ permission: rules }, input.subagentNames)
  const lines = [
    `## Your role: ${input.role.name}`,
    input.role.description ? `Mission: ${input.role.description}` : "",
    `Operating contract:`,
    `- Delegation: ${
      mayDelegate
        ? "you are authorised to delegate — you may create and supervise subagents with the task tool."
        : surface.delegate === "ask"
          ? "delegation requires your approval for each use, and this role does not hold an admitted delegation grant — do the work directly unless a delegation is explicitly approved."
          : "NOT authorised to delegate — you cannot create subagents; do the work directly and return a complete result."
    }`,
    surface.todo === "allow"
      ? "- Task tracking: you may use `todowrite` to track your steps."
      : surface.todo === "ask"
        ? "- Task tracking: `todowrite` requires approval; keep your own plan and report it if approval is unavailable."
        : "- Task tracking: do not rely on `todowrite`; keep your own plan and report it.",
    `- Collaboration: ${describe(surface.collaboration, "you may call `argus-collaboration` to publish/query discoveries, message peers and request verification.")}.`,
    `- Knowledge: ${describe(surface.intelligence, "you may call `argus-intelligence` for the engagement's read-only planning brief and skill guidance.")}.`,
    `- Failure reporting: ${describe(surface.repair, "you may call `argus-repair` to report a failure or inspect repair status.")}.`,
    `- Execution history: ${describe(surface.history, "you may call `argus-history` to inspect engagement/session history (prompt version, capability snapshot, skills, hierarchy, tasks, tool calls, evidence, collaboration and repair verdicts) and export a redacted JSON copy.")}.`,
    `- Capabilities: your effective permission surface resolves ${surface.permitted.length} registered tool(s) to allow, ${surface.approval.length} to approval-required and ${surface.denied.length} to deny. Call \`argus-capabilities\` for the exact, live list of what is registered, installed, permitted, denied or needing approval.`,
    `- Completion: return a concise handover — what you did, evidence, what is unverified, and anything the parent must decide.`,
  ]
  return lines.filter((line) => line.length > 0).join("\n")
}

export interface ArgusRuntimeContext {
  sessionID?: string
  role: string
  engagementID?: string
  target?: string
  parentSessionID?: string
  parentAgent?: string
  depth?: number
  /** Remaining delegation budget (max_depth - current depth), from real settings. */
  remainingDelegation?: number
  /** Remaining direct children this session may still create. */
  remainingDirectChildren?: number
  /**
   * Explicit delegation-capacity state, distinct across three cases:
   * - "available":   a bound engagement, authority capacity was read;
   * - "unavailable": a bound engagement, authority capacity could NOT be read;
   * - "not_applicable": no engagement is bound, so no authority admission
   *   check applies on that path (TaskTool skips registration without an
   *   engagement) — this must not be described as a failed lookup.
   */
  capacityState?: "available" | "unavailable" | "not_applicable"
  /**
   * Where the depth value came from:
   * - "record":         the authority's persisted agent record;
   * - "root_effective": a bound root before its first delegation, which the
   *   authority creates at depth 0 — an effective, not yet persisted, depth;
   * - "unknown":        a bound session whose authority depth could not be read.
   */
  depthBasis?: "record" | "root_effective" | "unknown"
  permittedTools?: string[]
  deniedTools?: string[]
}

/** Layer 3 — the runtime context block, built fresh for each execution. */
export function renderRuntimeContext(ctx: ArgusRuntimeContext): string {
  const lines = [
    "## Runtime context",
    `Role: ${ctx.role}`,
    ctx.sessionID ? `Session: ${ctx.sessionID}` : "",
    ctx.engagementID ? `Engagement: ${ctx.engagementID}` : "Engagement: none (ordinary conversation; do not start a security engagement unless the user asks for security work)",
    ctx.target ? `Authorised target: ${ctx.target}` : "",
    ctx.parentSessionID ? `Parent session: ${ctx.parentSessionID}${ctx.parentAgent ? ` (${ctx.parentAgent})` : ""}` : "Root agent (no parent)",
    ctx.depth !== undefined
      ? ctx.depthBasis === "root_effective"
        ? `Delegation depth: ${ctx.depth} (effective root — no collaboration record yet; the authority creates this session as a root at depth 0 on its first delegation)`
        : `Delegation depth: ${ctx.depth}`
      : ctx.depthBasis === "unknown"
        ? "Delegation depth: unknown (delegation authority depth could not be established — do not assume a root)"
        : "",
    ctx.remainingDelegation !== undefined
      ? `Remaining delegation budget: ${ctx.remainingDelegation}`
      : ctx.capacityState === "unavailable" || ctx.depthBasis === "unknown"
        ? "Remaining delegation budget: unknown (delegation authority data could not be read — do not assume budget; the authority will refuse past its limit)"
        : "",
    ctx.capacityState === "not_applicable"
      ? "Delegation capacity: not applicable (no engagement is bound to this session; no delegation authority limit is enforced on this path)"
      : ctx.capacityState === "unavailable"
        ? "Remaining direct children: unknown (delegation authority capacity could not be read — do not assume capacity; the authority will refuse past its limit)"
        : ctx.remainingDirectChildren !== undefined
          ? `Remaining direct children: ${ctx.remainingDirectChildren}`
          : "",
    ctx.permittedTools && ctx.permittedTools.length > 0
      ? `Permitted tools: ${ctx.permittedTools.slice(0, 60).join(", ")}${ctx.permittedTools.length > 60 ? ", …" : ""}`
      : "",
    ctx.deniedTools && ctx.deniedTools.length > 0 ? `Denied tools: ${ctx.deniedTools.slice(0, 60).join(", ")}${ctx.deniedTools.length > 60 ? ", …" : ""}` : "",
    `Prompt version: ${ARGUS_PROMPT_VERSION}`,
  ]
  return lines.filter((line) => line.length > 0).join("\n")
}

/** The full Argus layer stack for one execution (Layers 1–3). */
export function composeArgusInstructions(input: {
  role: Agent.Info
  rules?: readonly PermissionV1.Rule[]
  subagentNames?: readonly string[]
  runtime: ArgusRuntimeContext
}): string {
  return [
    ARGUS_CORE_INSTRUCTIONS,
    renderRoleContract({ role: input.role, rules: input.rules, subagentNames: input.subagentNames }),
    renderRuntimeContext({ ...input.runtime, role: input.role.name }),
  ].join("\n\n")
}
