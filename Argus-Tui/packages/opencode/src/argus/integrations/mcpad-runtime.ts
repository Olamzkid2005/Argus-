/**
 * mcpAD runtime integration — engagement governance and evidence capture.
 *
 * Every mcpAD call requires a validated engagement binding and, because the
 * server owns the AD/LDAP connection from ~/.msad.toml or MSAD_* environment
 * variables, the AD target that connection points at must be authorized for
 * that engagement. Argus never supplies or stores credentials. Read-only audit
 * results and optional writes are persisted as observed evidence.
 */
import {
  lookupEngagementScope,
  targetHost,
  type EngagementBinding,
  type EngagementScopeLookup,
} from "@/argus/engagement/session-binding"
import {
  MCPAD_EVIDENCE_TOOLS,
  MCPAD_READ_TOOLS,
  MCPAD_TOOL_NAMES_ALL,
  MCPAD_WRITE_TOOLS,
  mcpadToolId,
  type McpadToolName,
} from "./mcpad"
import {
  captureExternalObservation,
  buildExternalObservation,
  mcpResultText,
  type ExternalObservationInput,
  type ExternalObservationResult,
} from "./observed-evidence"

export { mcpResultText }

export type McpadAction = "read" | "write"

/**
 * Operator binding for the AD target mcpAD talks to. Takes priority over the
 * server-side MSAD_* settings so an engagement can explicitly pin its AD target.
 * `~/.msad.toml` is not parsed here; set this variable when the server uses it.
 */
export const MCPAD_TARGET_ENV = "ARGUS_MCPAD_TARGET"

const MCPAD_TARGET_ENV_ORDER = [
  MCPAD_TARGET_ENV,
  "MSAD_HOST",
  "MSAD_DOMAIN",
  "MSAD_BASE",
] as const

export type McpadAdTargetSource = (typeof MCPAD_TARGET_ENV_ORDER)[number]

export interface McpadAdTarget {
  raw: string
  host: string
  source: McpadAdTargetSource
}

export type McpadScopeLookup = (engagementId: string) => EngagementScopeLookup

function normalizeMcpadAdHost(raw: string): string {
  const text = raw.trim()
  if (!text) return ""
  // MSAD_BASE is often an LDAP DN (DC=corp,DC=local); compare the domain form.
  if (/(^|,)\s*dc\s*=/i.test(text)) {
    const dc = text
      .split(",")
      .map((part) => part.trim())
      .filter((part) => /^dc\s*=/i.test(part))
      .map((part) => part.replace(/^dc\s*=\s*/i, "").trim().toLowerCase())
      .filter(Boolean)
    if (dc.length > 0) return dc.join(".")
  }
  return targetHost(text).replace(/:\d+$/, "")
}

/**
 * Determine the AD target the mcpAD server will use, preferring the explicit
 * operator binding over the MSAD_* connection environment.
 */
export function resolveMcpadAdTarget(
  env: Record<string, string | undefined> = process.env,
): McpadAdTarget | undefined {
  for (const source of MCPAD_TARGET_ENV_ORDER) {
    const raw = String(env[source] ?? "").trim()
    if (!raw) continue
    const host = normalizeMcpadAdHost(raw)
    if (!host) continue
    return { raw, host, source }
  }
  return undefined
}

function hostAuthorizedByDomain(host: string, domain: string): boolean {
  const normalized = normalizeMcpadAdHost(domain.replace(/^\*\./, ""))
  if (!normalized) return false
  return host === normalized || host.endsWith(`.${normalized}`)
}

function checkMcpadAdTarget(
  binding: EngagementBinding,
  host: string,
  scopeLookup: McpadScopeLookup,
): { ok: true } | { ok: false; reason: string } {
  const unauthorized =
    `the AD target '${host}' is not authorized for engagement ${binding.engagementId}; ` +
    `set ${MCPAD_TARGET_ENV} or add the domain to the engagement scope`
  const bindingHost = normalizeMcpadAdHost(binding.target)
  if (bindingHost && host === bindingHost) return { ok: true }

  const lookup = scopeLookup(binding.engagementId)
  if (lookup.status === "found" && lookup.scope) {
    const scope = lookup.scope
    if (!scope.authorized && !scope.unscopedAllowed) return { ok: false, reason: unauthorized }
    if (scope.domains.some((domain) => hostAuthorizedByDomain(host, domain))) return { ok: true }
    if (scope.unscopedAllowed && scope.authorized && scope.domains.length === 0) {
      return { ok: true }
    }
  }
  return { ok: false, reason: unauthorized }
}

export interface McpadCallContext {
  action: McpadAction
  binding?: EngagementBinding
  engagementId?: string
  engagementTarget?: string
  targets: string[]
  targetArgs: string[]
  evidence: boolean
}

export type McpadCallDecision =
  | { ok: true; args: Record<string, unknown>; context: McpadCallContext }
  | { ok: false; error: string }

function refuse(tool: McpadToolName, reason: string): McpadCallDecision {
  return { ok: false, error: `refusing mcpad_${tool}: ${reason}` }
}

/**
 * Validate one mcpAD call. The tool must be a documented mcpAD tool and the
 * session must have a validated engagement binding. Read-only tools and the
 * optional, server-side-opt-in write tools are labelled separately; permission
 * rules decide which roles may call them.
 */
export function validateMcpadCall(input: {
  binding: EngagementBinding | undefined
  tool: McpadToolName
  args: Record<string, unknown> | undefined
  scopeLookup?: McpadScopeLookup
}): McpadCallDecision {
  const tool = input.tool
  const args = { ...(input.args ?? {}) } as Record<string, unknown>
  const binding = input.binding
  if (!(MCPAD_TOOL_NAMES_ALL as readonly string[]).includes(tool)) {
    return refuse(tool, "the tool is not a registered mcpAD tool")
  }
  if (!MCPAD_READ_TOOLS.has(tool) && !MCPAD_WRITE_TOOLS.has(tool)) {
    return refuse(tool, "the tool is not a registered mcpAD tool")
  }
  if (!binding || !binding.engagementId || !String(binding.target ?? "").trim()) {
    return refuse(
      tool,
      "no engagement is bound to this session. " +
        "Start an assessment with /assess, /recon, or /blitz, or open an engagement for the target first.",
    )
  }
  const active = binding as EngagementBinding
  const adTarget = resolveMcpadAdTarget()
  if (!adTarget) {
    return refuse(
      tool,
      `cannot determine the Active Directory target for engagement ${active.engagementId}; ` +
        `set ${MCPAD_TARGET_ENV} (or MSAD_HOST, MSAD_DOMAIN or MSAD_BASE) to the authorized AD target`,
    )
  }
  const authorization = checkMcpadAdTarget(
    active,
    adTarget.host,
    input.scopeLookup ?? lookupEngagementScope,
  )
  if (!authorization.ok) return refuse(tool, authorization.reason)
  const action: McpadAction = MCPAD_WRITE_TOOLS.has(tool) ? "write" : "read"
  return {
    ok: true,
    args,
    context: {
      action,
      binding: active,
      engagementId: active.engagementId,
      engagementTarget: active.target,
      targets: [],
      targetArgs: [],
      evidence: MCPAD_EVIDENCE_TOOLS.has(tool),
    },
  }
}

export type McpadEvidenceInput = Omit<
  ExternalObservationInput,
  "sourceTool" | "kind" | "toolId" | "note" | "action" | "targets" | "targetArgs"
> & {
  tool: McpadToolName
  context: McpadCallContext
}

const MCPAD_EVIDENCE_NOTE =
  "Observed through mcpAD Active Directory / LDAP audit tools; this is not a verified finding. " +
  "Directory objects, attributes, group memberships and descriptions can be sensitive — treat this data " +
  "as potentially sensitive. Optional write tools (add/remove group member, unlock account) are disabled " +
  "unless the server operator sets MCPAD_ALLOW_WRITE=1."

function observationInput(input: McpadEvidenceInput): ExternalObservationInput {
  return {
    sourceTool: "mcpad",
    kind: "mcpad_observation",
    toolId: mcpadToolId(input.tool),
    engagementId: input.engagementId,
    agent: input.agent,
    sessionID: input.sessionID,
    action: input.context.action,
    args: input.args,
    targets: input.context.targets,
    targetArgs: input.context.targetArgs,
    output: input.output,
    note: MCPAD_EVIDENCE_NOTE,
    collector: input.collector,
    evidenceBaseDir: input.evidenceBaseDir,
  }
}

/** Build the structured observation persisted as an mcpAD evidence log. */
export function buildMcpadObservation(input: McpadEvidenceInput): Record<string, unknown> {
  return buildExternalObservation(observationInput(input))
}

/** Persist one mcpAD observation through the existing evidence pipeline. */
export async function captureMcpadObservation(input: McpadEvidenceInput): Promise<ExternalObservationResult> {
  return captureExternalObservation(observationInput(input))
}
