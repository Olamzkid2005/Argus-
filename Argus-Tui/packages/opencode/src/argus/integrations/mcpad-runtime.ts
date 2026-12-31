/**
 * mcpAD runtime integration — engagement governance and evidence capture.
 *
 * Every mcpAD call requires a validated engagement binding. The server itself
 * owns the AD/LDAP connection from ~/.msad.toml or MSAD_* environment
 * variables; Argus never supplies or stores credentials. Read-only audit
 * results and optional writes are persisted as observed evidence.
 */
import type { EngagementBinding } from "@/argus/engagement/session-binding"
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
