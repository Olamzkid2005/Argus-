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
import type { Agent } from "../../agent/agent"
import { subagentMayDelegate } from "../../agent/subagent-permissions"
import { Permission } from "../../permission"
import { REGISTRY_TOOL_SPECS } from "../../tool/argus-tools.specs.generated"

/** Bumped when any layer's wording changes, so stale prompts are detectable. */
export const ARGUS_PROMPT_VERSION = "argus.prompt.v1"

/** Session metadata key that records which composition version a session used. */
export const PROMPT_VERSION_KEY = "argus.promptVersion"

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
  "Failure reporting: report failures with the tool, error, input and expected-vs-actual behaviour. Distinguish a target/security result (for example a 403, rejected credentials, no finding) from a genuine Argus defect; do not call a security outcome a bug, and do not hide a real defect.",
  "Observability: log what you did, what produced it and what it means, so the execution can be reconstructed afterwards. Do not silently swallow errors.",
  "Truthful reporting: never claim a step, test or check passed unless you observed it pass. Prefer 'not verified' over a confident guess.",
].join("\n")

/**
 * Layer 2 — a role contract built from the role's effective permissions, so
 * the prompt cannot drift from what the runtime actually allows (AC4.3).
 */
export function renderRoleContract(role: Agent.Info): string {
  // Same predicate the runtime uses to derive the child's `task` deny, so the
  // prompt can never claim a delegation right the runtime does not grant.
  const mayDelegate = subagentMayDelegate(role)
  const mayTodo = Permission.evaluate("todowrite", "*", role.permission).action === "allow"
  const mayCollaborate = Permission.evaluate("argus-collaboration", "*", role.permission).action !== "deny"
  const mayIntelligence = Permission.evaluate("argus-intelligence", "*", role.permission).action !== "deny"
  const lines = [
    `## Your role: ${role.name}`,
    role.description ? `Mission: ${role.description}` : "",
    `Operating contract:`,
    `- Delegation: you are ${mayDelegate ? "authorised to delegate — you may create and supervise subagents with the task tool." : "NOT authorised to delegate — you cannot create subagents; do the work directly and return a complete result."}`,
    mayTodo
      ? "- Task tracking: you may use `todowrite` to track your steps."
      : "- Task tracking: do not rely on `todowrite`; keep your own plan and report it.",
    mayCollaborate
      ? "- Collaboration: you may call `argus-collaboration` to publish/query discoveries, message peers and request verification."
      : "- Collaboration: `argus-collaboration` is not available to your role.",
    mayIntelligence
      ? "- Knowledge: you may call `argus-intelligence` for the engagement's read-only planning brief and skill guidance."
      : "- Knowledge: `argus-intelligence` is not available to your role.",
    `- Capabilities: your effective permission surface currently covers about ${toolCount(role)} registered tools. Call \`argus-capabilities\` for the exact, live list of what is registered, installed, permitted, denied or needing approval.`,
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
    ctx.depth !== undefined ? `Delegation depth: ${ctx.depth}` : "",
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
  runtime: ArgusRuntimeContext
}): string {
  return [
    ARGUS_CORE_INSTRUCTIONS,
    renderRoleContract(input.role),
    renderRuntimeContext({ ...input.runtime, role: input.role.name }),
  ].join("\n\n")
}
