/**
 * Shared evidence capture for the new optional external MCP integrations
 * (mcpAD and Pentester MCP).
 *
 * It reuses the existing EvidenceCollector and provenance manifest so every
 * module follows the same rules as Twinjar and Radiochron:
 *   - persisted output is redacted with `redactSecrets` and bounded in size;
 *   - provenance records `source_tool`, the concrete external tool id, action,
 *     target endpoints/argument names and timestamp;
 *   - observation records `verification_status: "observed"` — never verified.
 */
import { randomBytes } from "node:crypto"
import { join } from "node:path"
import { EvidenceCollector } from "@/argus/evidence/collector"
import { ConfigLoader } from "@/argus/config/loader"
import { StoragePaths } from "@/argus/storage/paths"
import { redactSecrets } from "@/argus/shared/redaction"

type McpContent = { content?: Array<{ type?: string; text?: string }> }

/** Concatenate the text content blocks of an MCP tool result. */
export function mcpResultText(result: McpContent | undefined): string {
  if (!result?.content) return ""
  return result.content
    .filter((item) => item.type === "text" && typeof item.text === "string")
    .map((item) => item.text as string)
    .join("\n")
}

function summarizeArgumentValue(value: unknown): unknown {
  if (typeof value === "string") return redactSecrets(value).slice(0, 200)
  if (typeof value === "number" || typeof value === "boolean" || value === null) return value
  if (Array.isArray(value)) return { type: "array", length: value.length }
  if (typeof value === "object") return { type: "object", keys: Object.keys(value as object).sort().slice(0, 20) }
  return undefined
}

/** Summarize call arguments without copying nested payloads or secrets into evidence. */
export function observedArgumentsSummary(args: Record<string, unknown>): Record<string, unknown> {
  const summary: Record<string, unknown> = {}
  for (const [key, value] of Object.entries(args)) {
    const normalized = summarizeArgumentValue(value)
    if (normalized !== undefined) summary[key] = normalized
  }
  return summary
}

export interface ExternalObservationInput {
  /** Integration source tag stored in evidence provenance (e.g. "mcpad"). */
  sourceTool: "mcpad" | "pentester"
  /** Observation kind stored in the JSON log (e.g. "mcpad_observation"). */
  kind: string
  /** Concrete MCP tool id (e.g. "mcpad_find_users"). */
  toolId: string
  engagementId: string
  agent: string
  sessionID?: string
  action: string
  args: Record<string, unknown>
  targets?: string[]
  targetArgs?: string[]
  output: string
  /** Tool-specific boundary note carried with the observation. */
  note: string
  /** Test overrides. */
  collector?: EvidenceCollector
  evidenceBaseDir?: string
}

export interface ExternalObservationResult {
  ok: boolean
  packageId?: string
  artifactPath?: string
  manifestPath?: string
  error?: string
  observation?: Record<string, unknown>
}

/** Build the structured observation persisted as an external-tool evidence log. */
export function buildExternalObservation(input: ExternalObservationInput): Record<string, unknown> {
  const output = redactSecrets(String(input.output ?? "")).slice(0, 12000)
  return {
    kind: input.kind,
    timestamp: new Date().toISOString(),
    engagement_id: input.engagementId,
    agent: input.agent,
    session_id: input.sessionID ? redactSecrets(input.sessionID) : null,
    source_tool: input.sourceTool,
    external_tool: input.toolId,
    action: input.action,
    target_endpoints: (input.targets ?? []).map((target) => redactSecrets(target)),
    target_arguments: input.targetArgs ?? [],
    arguments_summary: observedArgumentsSummary(input.args),
    observation: output,
    verification_status: "observed",
    note: input.note,
  }
}

/**
 * Persist one observation through the existing evidence pipeline. Best effort:
 * a storage failure never breaks the tool result.
 */
export async function captureExternalObservation(input: ExternalObservationInput): Promise<ExternalObservationResult> {
  try {
    const observation = buildExternalObservation(input)
    const body = JSON.stringify(observation, null, 2)
    const baseDir = input.evidenceBaseDir ?? StoragePaths.evidenceDir
    const collector =
      input.collector ?? new EvidenceCollector(baseDir, ConfigLoader.loadEvidenceConfig())
    const slug = input.toolId.replace(/[^a-zA-Z0-9_-]+/g, "-").slice(0, 80)
    const packageId = `${input.sourceTool}-${slug}-${Date.now().toString(36)}-${randomBytes(2).toString("hex")}`
    const artifact = await collector.saveLog(input.engagementId, packageId, body)
    const manifest = await collector.createPackage(input.engagementId, packageId, [artifact], {
      source_tool: input.sourceTool,
      target_url: input.targets?.[0] ? redactSecrets(input.targets[0]) : undefined,
      phase: input.agent === "verifier" ? "verify" : undefined,
    })
    return {
      ok: true,
      packageId,
      artifactPath: artifact.path,
      manifestPath: join(baseDir, input.engagementId, "artifacts", packageId, "manifest.json"),
      observation: { ...observation, package_hash: manifest.package_hash },
    }
  } catch (error) {
    return {
      ok: false,
      error: redactSecrets(error instanceof Error ? error.message : String(error)).slice(0, 400),
    }
  }
}
