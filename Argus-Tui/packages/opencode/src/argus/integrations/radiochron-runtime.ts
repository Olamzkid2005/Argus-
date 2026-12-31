/**
 * Radiochron runtime integration — engagement governance, target scope checks
 * and evidence capture.
 *
 * Kept separate from `radiochron.ts` so configuration loading does not pull in
 * the tool/session runtime. Everything here reuses existing Argus controls:
 *   - engagement identity comes from the session's validated binding
 *     (`session-binding.ts`), never from the model's arguments;
 *   - caller-supplied network targets use the same engagement-target match and
 *     network egress allowlist gate as Twinjar/shell/webfetch;
 *   - observation evidence goes through the existing `EvidenceCollector` and
 *     provenance manifest (`source_tool: "radiochron"`);
 *   - persisted outputs pass through `redactSecrets`. SSIDs, BSSIDs, Bluetooth
 *     addresses and advertisement payloads are treated as potentially sensitive.
 */
import { randomBytes } from "node:crypto"
import { join } from "node:path"
import type { Client } from "@modelcontextprotocol/sdk/client/index.js"
import { checkShellDestination } from "@/tool/argus-tools"
import { targetMismatchError, type EngagementBinding } from "@/argus/engagement/session-binding"
import { redactSecrets } from "@/argus/shared/redaction"
import { EvidenceCollector } from "@/argus/evidence/collector"
import { ConfigLoader } from "@/argus/config/loader"
import { StoragePaths } from "@/argus/storage/paths"
import {
  RADIOCHRON_EVIDENCE_TOOLS,
  RADIOCHRON_READ_TOOLS,
  RADIOCHRON_STATE_TOOLS,
  RADIOCHRON_TARGET_ARGS,
  RADIOCHRON_TARGET_TOOLS,
  radiochronToolId,
  type RadiochronTargetArg,
  type RadiochronToolName,
} from "./radiochron"

export type RadiochronScopeVerdict = { ok: true } | { ok: false; reason: string }
export type RadiochronScopeCheck = (target: unknown) => RadiochronScopeVerdict

export interface RadiochronScopeChecks {
  /** Network egress scope (shell/webfetch/Twinjar gate: explicit allowlist required). */
  egress: RadiochronScopeCheck
}

const DEFAULT_CHECKS: RadiochronScopeChecks = {
  egress: checkShellDestination,
}

export type RadiochronAction = "read" | "state" | "network"

export interface RadiochronCallContext {
  action: RadiochronAction
  binding?: EngagementBinding
  engagementId?: string
  engagementTarget?: string
  /** Validated, normalized caller-supplied targets (empty for local-only calls). */
  targets: string[]
  /** Observation should be persisted as evidence through EvidenceCollector. */
  evidence: boolean
  /** Names of caller-supplied target arguments (for provenance). */
  targetArgs: RadiochronTargetArg[]
}

export type RadiochronCallDecision =
  | { ok: true; args: Record<string, unknown>; context: RadiochronCallContext }
  | { ok: false; error: string }

const SCHEME_URL = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//
const HTTP_URL = /^https?:\/\//i
const DNS_NAME = /^[a-zA-Z0-9](?:[a-zA-Z0-9.-]*[a-zA-Z0-9])?\.?$/

function refuse(tool: RadiochronToolName, reason: string): RadiochronCallDecision {
  return { ok: false, error: `refusing radiochron_${tool}: ${reason}` }
}

function isHttpUrl(value: string): boolean {
  try {
    const parsed = new URL(value)
    return parsed.protocol === "http:" || parsed.protocol === "https:"
  } catch {
    return false
  }
}

function bindingScheme(binding: EngagementBinding): string {
  const match = /^([a-zA-Z][a-zA-Z0-9+.-]*):\/\//.exec(binding.target)
  const scheme = match ? match[1]!.toLowerCase() : "https"
  return scheme === "http" || scheme === "https" ? scheme : "https"
}

/**
 * Validate and normalize one caller-supplied target argument for the scope
 * gates. A bare host or host:port is given the engagement target's scheme so
 * default ports normalize consistently; an explicit URL keeps its scheme.
 */
function normalizeTarget(
  tool: RadiochronToolName,
  arg: RadiochronTargetArg,
  value: unknown,
  binding: EngagementBinding,
): { ok: true; target: string } | { ok: false; error: string } {
  if (typeof value !== "string") {
    return { ok: false, error: `refusing radiochron_${tool}: ${arg} must be a non-empty string` }
  }
  const text = value.trim()
  if (!text) {
    return { ok: false, error: `refusing radiochron_${tool}: ${arg} must be a non-empty string` }
  }
  if (/[\s\r\n\0]/.test(text)) {
    return { ok: false, error: `refusing radiochron_${tool}: ${arg} must not contain whitespace or control characters` }
  }

  if (arg === "captive_portal_url") {
    if (!HTTP_URL.test(text) || !isHttpUrl(text)) {
      return { ok: false, error: `refusing radiochron_${tool}: captive_portal_url must be a full http:// or https:// URL` }
    }
    return { ok: true, target: text }
  }

  if (arg === "dns_name") {
    if (SCHEME_URL.test(text) || text.includes("/") || !DNS_NAME.test(text)) {
      return { ok: false, error: `refusing radiochron_${tool}: dns_name must be a hostname like example.com` }
    }
    return { ok: true, target: `${bindingScheme(binding)}://${text}` }
  }

  // Host, host:port or URL target. Reject other argument shapes so scope checks
  // cannot be skipped by passing malformed data to the server.
  const withScheme = SCHEME_URL.test(text) ? text : `${bindingScheme(binding)}://${text}`
  if (!isHttpUrl(withScheme)) {
    return { ok: false, error: `refusing radiochron_${tool}: ${arg} must be a host, host:port or http(s) URL` }
  }
  return { ok: true, target: withScheme }
}

/**
 * Decide whether one RadioChron tool call may run and normalize its context.
 *
 * - Every RadioChron tool requires a validated engagement binding on the
 *   session; radio observations and connectivity diagnostics are assessment
 *   data and must belong to an engagement.
 * - Local read-only tools need no scope check beyond the binding.
 * - Local-state tools (`chronicle_start`, `chronicle_stop`, `ble_tracker_reset`,
 *   `ble_observe`) only change RadioChron's local journal/history and carry no
 *   network target.
 * - Target-capable tools (`connectivity_diagnose`, `diagnose_incident`) are
 *   local-only when no target argument is supplied. Every supplied target
 *   argument must match the engagement target and pass the explicit network
 *   egress allowlist before the MCP call is sent.
 */
export function validateRadiochronCall(input: {
  binding: EngagementBinding | undefined
  tool: RadiochronToolName
  args: Record<string, unknown> | undefined
  checks?: RadiochronScopeChecks
}): RadiochronCallDecision {
  const tool = input.tool
  const args = { ...(input.args ?? {}) } as Record<string, unknown>
  const checks = input.checks ?? DEFAULT_CHECKS
  const binding = input.binding

  if (
    !RADIOCHRON_READ_TOOLS.has(tool) &&
    !RADIOCHRON_STATE_TOOLS.has(tool) &&
    !RADIOCHRON_TARGET_TOOLS.has(tool)
  ) {
    return refuse(tool, "the tool is not a registered RadioChron tool")
  }

  if (!binding || !binding.engagementId || !String(binding.target ?? "").trim()) {
    return refuse(
      tool,
      "no engagement is bound to this session. " +
        "Start an assessment with /assess, /recon, or /blitz, or open an engagement for the target first.",
    )
  }
  const active = binding as EngagementBinding

  if (RADIOCHRON_STATE_TOOLS.has(tool)) {
    return {
      ok: true,
      args,
      context: {
        action: "state",
        binding: active,
        engagementId: active.engagementId,
        engagementTarget: active.target,
        targets: [],
        evidence: false,
        targetArgs: [],
      },
    }
  }

  const targets: string[] = []
  const targetArgs: RadiochronTargetArg[] = []
  if (RADIOCHRON_TARGET_TOOLS.has(tool)) {
    for (const arg of RADIOCHRON_TARGET_ARGS) {
      if (args[arg] === undefined) continue
      const normalized = normalizeTarget(tool, arg, args[arg], active)
      if (!normalized.ok) return refuse(tool, normalized.error.replace(/^refusing [^:]+:\s*/, ""))
      const mismatch = targetMismatchError(active, normalized.target, radiochronToolId(tool))
      if (mismatch) return refuse(tool, mismatch.replace(/^refusing [^:]+:\s*/, ""))
      const egress = checks.egress(normalized.target)
      if (!egress.ok) return refuse(tool, egress.reason)
      targets.push(normalized.target)
      targetArgs.push(arg)
    }
  }

  return {
    ok: true,
    args,
    context: {
      action: targets.length > 0 ? "network" : "read",
      binding: active,
      engagementId: active.engagementId,
      engagementTarget: active.target,
      targets,
      evidence: RADIOCHRON_EVIDENCE_TOOLS.has(tool),
      targetArgs,
    },
  }
}

// ── MCP result extraction ─────────────────────────────────────────────

type McpContent = { content?: Array<{ type?: string; text?: string }> }

export function radiochronResultText(result: McpContent | undefined): string {
  if (!result?.content) return ""
  return result.content
    .filter((item) => item.type === "text" && typeof item.text === "string")
    .map((item) => item.text as string)
    .join("\n")
}

// ── Evidence capture ──────────────────────────────────────────────────

export interface RadiochronEvidenceInput {
  engagementId: string
  agent: string
  sessionID?: string
  tool: RadiochronToolName
  args: Record<string, unknown>
  context: RadiochronCallContext
  output: string
  /** Test overrides. */
  collector?: EvidenceCollector
  evidenceBaseDir?: string
}

export interface RadiochronEvidenceResult {
  ok: boolean
  packageId?: string
  artifactPath?: string
  manifestPath?: string
  error?: string
  observation?: Record<string, unknown>
}

function summarizeArgumentValue(value: unknown): unknown {
  if (typeof value === "string") return redactSecrets(value).slice(0, 200)
  if (typeof value === "number" || typeof value === "boolean" || value === null) return value
  if (Array.isArray(value)) return { type: "array", length: value.length }
  if (typeof value === "object") return { type: "object", keys: Object.keys(value as object).sort().slice(0, 20) }
  return undefined
}

/** Summarize call arguments without copying nested payloads or secrets into evidence. */
export function radiochronArgumentsSummary(args: Record<string, unknown>): Record<string, unknown> {
  const summary: Record<string, unknown> = {}
  for (const [key, value] of Object.entries(args)) {
    const normalized = summarizeArgumentValue(value)
    if (normalized !== undefined) summary[key] = normalized
  }
  return summary
}

/** Build the structured observation persisted as a RadioChron evidence log. */
export function buildRadiochronObservation(input: RadiochronEvidenceInput): Record<string, unknown> {
  // Redact free-text output before JSON serialization, matching Twinjar.
  const output = redactSecrets(String(input.output ?? "")).slice(0, 12000)
  const observation: Record<string, unknown> = {
    kind: "radiochron_observation",
    timestamp: new Date().toISOString(),
    engagement_id: input.engagementId,
    agent: input.agent,
    session_id: input.sessionID ? redactSecrets(input.sessionID) : null,
    source_tool: "radiochron",
    radiochron_tool: radiochronToolId(input.tool),
    action: input.context.action,
    target_endpoints: input.context.targets.map((target) => redactSecrets(target)),
    target_arguments: input.context.targetArgs,
    arguments_summary: radiochronArgumentsSummary(input.args),
    observation: output,
    verification_status: "observed",
    note:
      "Observed through RadioChron local Wi-Fi/BLE diagnostics; this is not a verified finding. " +
      "SSIDs, BSSIDs, Bluetooth addresses and advertisement payloads can be sensitive — treat this data " +
      "as potentially sensitive. RadioChron does not capture handshakes, deauthenticate, create evil twins " +
      "or crack WPA keys.",
  }
  return observation
}

/**
 * Persist one observation through the existing evidence pipeline. Best effort:
 * a storage failure never breaks the tool result.
 */
export async function captureRadiochronObservation(input: RadiochronEvidenceInput): Promise<RadiochronEvidenceResult> {
  try {
    const observation = buildRadiochronObservation(input)
    const body = JSON.stringify(observation, null, 2)
    const baseDir = input.evidenceBaseDir ?? StoragePaths.evidenceDir
    const collector =
      input.collector ?? new EvidenceCollector(baseDir, ConfigLoader.loadEvidenceConfig())
    const packageId = `radiochron-${input.tool.replace(/_/g, "-")}-${Date.now().toString(36)}-${randomBytes(2).toString("hex")}`
    const artifact = await collector.saveLog(input.engagementId, packageId, body)
    const manifest = await collector.createPackage(input.engagementId, packageId, [artifact], {
      source_tool: "radiochron",
      target_url: input.context.targets[0] ? redactSecrets(input.context.targets[0]) : undefined,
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
