/**
 * Twinjar runtime integration — engagement governance, MCP record resolution
 * and evidence capture.
 *
 * Kept separate from `twinjar.ts` so configuration loading does not pull in the
 * tool/session runtime. Everything here reuses existing Argus controls:
 *   - engagement identity comes from the session's validated binding
 *     (`session-binding.ts`), never from the model's arguments;
 *   - target scope uses the same `checkNativeScope` (read) and
 *     `checkShellDestination` (network egress) gates as the native tools;
 *   - evidence goes through the existing `EvidenceCollector` and provenance
 *     manifest (`source_tool: "twinjar"`);
 *   - credentials are never requested or exposed: Twinjar masks cookies and
 *     tokens itself, and anything persisted passes through `redactSecrets`.
 */
import { randomBytes } from "node:crypto"
import { join } from "node:path"
import type { Client } from "@modelcontextprotocol/sdk/client/index.js"
import { CallToolResultSchema } from "@modelcontextprotocol/sdk/types.js"
import { checkNativeScope, checkShellDestination } from "@/tool/argus-tools"
import { targetMismatchError, type EngagementBinding } from "@/argus/engagement/session-binding"
import { redactSecrets } from "@/argus/shared/redaction"
import { EvidenceCollector } from "@/argus/evidence/collector"
import { ConfigLoader } from "@/argus/config/loader"
import { StoragePaths } from "@/argus/storage/paths"
import {
  TWINJAR_READ_TOOLS,
  TWINJAR_SEND_TOOLS,
  TWINJAR_SERVER_NAME,
  parseTwinjarRecordTarget,
  parseTwinjarTargets,
  twinjarRequestCharacteristics,
  twinjarToolId,
  type TwinjarToolName,
} from "./twinjar"

export type TwinjarScopeVerdict = { ok: true } | { ok: false; reason: string }
export type TwinjarScopeCheck = (target: unknown) => TwinjarScopeVerdict

export interface TwinjarScopeChecks {
  /** Read/selection scope (native target gate: blocked + allowlist). */
  read: TwinjarScopeCheck
  /** Network egress scope (shell/webfetch gate: explicit allowlist required). */
  egress: TwinjarScopeCheck
}

const DEFAULT_CHECKS: TwinjarScopeChecks = {
  read: checkNativeScope,
  egress: checkShellDestination,
}

export interface TwinjarRecordedContext {
  id: string
  method: string
  url: string
}

export type TwinjarRecordedResult =
  | { ok: true; record: TwinjarRecordedContext }
  | { ok: false; error: string }

export interface TwinjarCallContext {
  action: "setup" | "read" | "send"
  binding?: EngagementBinding
  engagementId?: string
  engagementTarget?: string
  url?: string
  method?: string
  requestId?: string
  account?: string
  accounts?: string[]
  /** Output must be checked against the engagement target before disclosure. */
  postcheck: boolean
  /** Observation should be persisted as evidence through EvidenceCollector. */
  evidence: boolean
}

export type TwinjarCallDecision =
  | { ok: true; args: Record<string, unknown>; context: TwinjarCallContext }
  | { ok: false; error: string }

const REQUEST_ID = /^r\d+$/
const HTTP_METHOD = /^[A-Z]{2,10}$/

function isHttpUrl(value: string): boolean {
  try {
    const parsed = new URL(value)
    return parsed.protocol === "http:" || parsed.protocol === "https:"
  } catch {
    return false
  }
}

export function twinjarHostname(target: string): string {
  const raw = String(target ?? "").trim()
  if (!raw) return ""
  const withScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(raw) ? raw : `https://${raw}`
  try {
    return new URL(withScheme).hostname.toLowerCase()
  } catch {
    return raw.toLowerCase()
  }
}

function refuse(tool: TwinjarToolName, reason: string): TwinjarCallDecision {
  return { ok: false, error: `refusing twinjar_${tool}: ${reason}` }
}

function requireBinding(tool: TwinjarToolName, binding: EngagementBinding | undefined): string | undefined {
  if (!binding || !binding.engagementId || !String(binding.target ?? "").trim()) {
    return (
      `no engagement is bound to this session. ` +
      "Start an assessment with /assess, /recon, or /blitz, or open an engagement for the target first."
    )
  }
  return undefined
}

/**
 * Decide whether one Twinjar tool call may run and normalise its arguments.
 *
 * - `status` / `connect_browser` are setup calls and need no engagement; they
 *   neither read recorded traffic nor send a request.
 * - `list_requests` / `get_request` require a validated engagement binding and
 *   are limited to the engagement target's host (a `site` argument outside the
 *   engagement target is refused; omitting `site` is scoped to the engagement
 *   target instead of exposing every site shared with Twinjar).
 * - `send_request` / `compare_accounts` additionally require the resolved
 *   target to pass the engagement target match and the network egress scope
 *   gate. A recorded request id is resolved to its target first (by the caller)
 *   so an out-of-scope request is never sent.
 *
 * Twinjar's own send permission (Nothing / Reads / Anything, default Reads) is
 * enforced by Twinjar; Argus never changes it and never retries a refusal.
 */
export function validateTwinjarCall(input: {
  binding: EngagementBinding | undefined
  tool: TwinjarToolName
  args: Record<string, unknown> | undefined
  recorded?: TwinjarRecordedResult
  checks?: TwinjarScopeChecks
}): TwinjarCallDecision {
  const tool = input.tool
  const args = { ...(input.args ?? {}) } as Record<string, unknown>
  const checks = input.checks ?? DEFAULT_CHECKS
  const binding = input.binding

  if (!TWINJAR_READ_TOOLS.has(tool) && !TWINJAR_SEND_TOOLS.has(tool)) {
    return {
      ok: true,
      args,
      context: { action: "setup", binding, engagementId: binding?.engagementId, engagementTarget: binding?.target, postcheck: false, evidence: false },
    }
  }

  const unbound = requireBinding(tool, binding)
  if (unbound) return refuse(tool, unbound)
  const active = binding as EngagementBinding

  if (tool === "list_requests") {
    const rawSite = typeof args.site === "string" ? args.site.trim() : ""
    const site = rawSite || twinjarHostname(active.target)
    if (!site) return refuse(tool, "the engagement target has no hostname to scope recorded traffic to")
    const mismatch = targetMismatchError(active, site, twinjarToolId(tool))
    if (mismatch) return refuse(tool, mismatch.replace(/^refusing [^:]+:\s*/, ""))
    const scope = checks.read(site)
    if (!scope.ok) return refuse(tool, scope.reason)
    args.site = site
    return {
      ok: true,
      args,
      context: {
        action: "read",
        binding: active,
        engagementId: active.engagementId,
        engagementTarget: active.target,
        url: site,
        postcheck: true,
        evidence: false,
      },
    }
  }

  if (tool === "get_request") {
    const id = typeof args.id === "string" ? args.id.trim() : ""
    if (!REQUEST_ID.test(id)) return refuse(tool, 'id must be a recorded request id like "r12"')
    args.id = id
    return {
      ok: true,
      args,
      context: {
        action: "read",
        binding: active,
        engagementId: active.engagementId,
        engagementTarget: active.target,
        requestId: id,
        postcheck: true,
        evidence: false,
      },
    }
  }

  if (tool === "compare_accounts") {
    const id = typeof args.request === "string" ? args.request.trim() : ""
    if (!REQUEST_ID.test(id)) return refuse(tool, 'request is required and must be a recorded request id like "r12"')
    if (!input.recorded) {
      return refuse(tool, `could not resolve the target of recorded request ${id}; refusing to send it without scope validation`)
    }
    if (!input.recorded.ok) return refuse(tool, input.recorded.error)
    const url = input.recorded.record.url
    if (!isHttpUrl(url)) return refuse(tool, `recorded request ${id} has no usable HTTP target`)
    const mismatch = targetMismatchError(active, url, twinjarToolId(tool))
    if (mismatch) return refuse(tool, mismatch.replace(/^refusing [^:]+:\s*/, ""))
    const egress = checks.egress(url)
    if (!egress.ok) return refuse(tool, egress.reason)
    let accounts: string[] | undefined
    if (args.as !== undefined) {
      if (!Array.isArray(args.as) || args.as.some((item) => typeof item !== "string" || !item.trim())) {
        return refuse(tool, "as must be an array of account names")
      }
      accounts = (args.as as string[]).map((item) => item.trim()).slice(0, 10)
      if (accounts.length !== (args.as as string[]).length) return refuse(tool, "as accepts at most 10 accounts")
    }
    return {
      ok: true,
      args,
      context: {
        action: "send",
        binding: active,
        engagementId: active.engagementId,
        engagementTarget: active.target,
        url,
        method: input.recorded.record.method,
        requestId: id,
        accounts,
        postcheck: false,
        evidence: true,
      },
    }
  }

  // send_request
  const rawId = args.request === undefined ? "" : String(args.request).trim()
  if (args.request !== undefined && !REQUEST_ID.test(rawId)) {
    return refuse(tool, 'request must be a recorded request id like "r12"')
  }
  const explicitUrl = typeof args.url === "string" ? args.url.trim() : ""
  if (args.url !== undefined && (!explicitUrl || !isHttpUrl(explicitUrl))) {
    return refuse(tool, "url must be a full http:// or https:// address")
  }
  if (!rawId && !explicitUrl) {
    return refuse(tool, "send_request needs a recorded request id or an explicit url")
  }
  let recorded: TwinjarRecordedContext | undefined
  if (rawId) {
    if (!input.recorded) {
      return refuse(tool, `could not resolve the target of recorded request ${rawId}; refusing to send it without scope validation`)
    }
    if (!input.recorded.ok) return refuse(tool, input.recorded.error)
    recorded = input.recorded.record
    const recordedMismatch = targetMismatchError(active, recorded.url, twinjarToolId(tool))
    if (recordedMismatch) return refuse(tool, recordedMismatch.replace(/^refusing [^:]+:\s*/, ""))
    const recordedScope = checks.read(recorded.url)
    if (!recordedScope.ok) return refuse(tool, recordedScope.reason)
  }
  const url = explicitUrl || recorded?.url || ""
  if (!isHttpUrl(url)) return refuse(tool, "could not determine an HTTP target for the request")
  const mismatch = targetMismatchError(active, url, twinjarToolId(tool))
  if (mismatch) return refuse(tool, mismatch.replace(/^refusing [^:]+:\s*/, ""))
  const egress = checks.egress(url)
  if (!egress.ok) return refuse(tool, egress.reason)
  const requestedMethod = typeof args.method === "string" ? args.method.trim().toUpperCase() : ""
  if (requestedMethod && !HTTP_METHOD.test(requestedMethod)) {
    return refuse(tool, `method '${requestedMethod}' is not a valid HTTP method`)
  }
  const method = requestedMethod || recorded?.method || "GET"
  const account = typeof args.as === "string" && args.as.trim() ? args.as.trim() : undefined
  if (args.as !== undefined && !account) return refuse(tool, "as must be a non-empty account name when supplied")
  return {
    ok: true,
    args,
    context: {
      action: "send",
      binding: active,
      engagementId: active.engagementId,
      engagementTarget: active.target,
      url,
      method,
      requestId: rawId || undefined,
      account,
      postcheck: false,
      evidence: true,
    },
  }
}

/**
 * Fail-closed disclosure check for read tools: every target the result reveals
 * must still be inside the engagement target and configured scope. Returning a
 * refusal instead of the raw output keeps unrelated browser recordings out of
 * the conversation.
 */
export function validateTwinjarOutputScope(input: {
  tool: TwinjarToolName
  output: string
  binding: EngagementBinding | undefined
  checks?: TwinjarScopeChecks
}): { ok: true } | { ok: false; error: string } {
  if (input.tool !== "get_request" && input.tool !== "list_requests") return { ok: true }
  if (!input.binding) return { ok: true }
  const checks = input.checks ?? DEFAULT_CHECKS
  const targets = parseTwinjarTargets(input.tool, input.output)
  for (const target of targets) {
    const mismatch = targetMismatchError(input.binding, target.url, twinjarToolId(input.tool))
    if (mismatch) {
      return {
        ok: false,
        error:
          `${mismatch.replace(/^refusing [^:]+:\s*/, "")} The Twinjar result was withheld because it contains a target outside ` +
          "the engagement scope.",
      }
    }
    const scope = checks.read(target.url)
    if (!scope.ok) {
      return {
        ok: false,
        error: `${scope.reason} The Twinjar result was withheld because it contains a target outside the engagement scope.`,
      }
    }
  }
  return { ok: true }
}

// ── MCP record resolution ─────────────────────────────────────────────

type McpContent = { content?: Array<{ type?: string; text?: string }> }

export function twinjarResultText(result: McpContent | undefined): string {
  if (!result?.content) return ""
  return result.content
    .filter((item) => item.type === "text" && typeof item.text === "string")
    .map((item) => item.text as string)
    .join("\n")
}

/**
 * Resolve a recorded request id to its target through Twinjar's read-only
 * `get_request` tool (bounded body) before any send is allowed. Never returns
 * the response body; only the method and URL needed for the scope gate.
 */
export async function resolveTwinjarRecordContext(
  client: Client | undefined,
  requestId: string,
): Promise<TwinjarRecordedResult> {
  if (!REQUEST_ID.test(requestId)) {
    return { ok: false, error: `request id '${requestId}' is not a recorded request id like "r12"` }
  }
  if (!client) {
    return { ok: false, error: `Twinjar MCP server '${TWINJAR_SERVER_NAME}' is not connected` }
  }
  try {
    const result = await client.callTool(
      { name: "get_request", arguments: { id: requestId, body_limit: 100 } },
      CallToolResultSchema,
      { timeout: 20_000 },
    )
    const text = twinjarResultText(result as McpContent)
    if ((result as { isError?: boolean }).isError) {
      const reason = redactSecrets(text || "Twinjar refused the request").slice(0, 300)
      return { ok: false, error: `Twinjar could not resolve recorded request ${requestId}: ${reason}` }
    }
    const target = parseTwinjarRecordTarget(text)
    if (!target) {
      return {
        ok: false,
        error: `Twinjar returned request ${requestId} without a parseable HTTP target line`,
      }
    }
    return { ok: true, record: { id: requestId, method: target.method, url: target.url } }
  } catch (error) {
    return {
      ok: false,
      error: `Twinjar could not resolve recorded request ${requestId}: ${redactSecrets(
        error instanceof Error ? error.message : String(error),
      ).slice(0, 300)}`,
    }
  }
}

// ── Evidence capture ──────────────────────────────────────────────────

export interface TwinjarEvidenceInput {
  engagementId: string
  agent: string
  sessionID?: string
  tool: TwinjarToolName
  args: Record<string, unknown>
  context: TwinjarCallContext
  output: string
  /** Test overrides. */
  collector?: EvidenceCollector
  evidenceBaseDir?: string
}

export interface TwinjarEvidenceResult {
  ok: boolean
  packageId?: string
  artifactPath?: string
  manifestPath?: string
  error?: string
  observation?: Record<string, unknown>
}

/** Build the structured observation persisted as a Twinjar evidence log. */
export function buildTwinjarObservation(input: TwinjarEvidenceInput): Record<string, unknown> {
  // Redact every free-text value BEFORE JSON serialization: running the
  // header/cookie regexes over serialized JSON breaks escapes (a cookie value
  // consumed the escaped newline/quote) and produces invalid JSON evidence.
  const output = redactSecrets(String(input.output ?? "")).slice(0, 8000)
  const observation: Record<string, unknown> = {
    kind: "twinjar_observation",
    timestamp: new Date().toISOString(),
    engagement_id: input.engagementId,
    agent: input.agent,
    session_id: input.sessionID ? redactSecrets(input.sessionID) : null,
    source_tool: "twinjar",
    twinjar_tool: twinjarToolId(input.tool),
    action: input.tool === "compare_accounts" ? "account_comparison" : "request_replay",
    request_id:
      input.context.requestId ??
      (typeof input.args.request === "string" ? input.args.request : null),
    method: input.context.method ?? null,
    target_endpoint: input.context.url ? redactSecrets(input.context.url) : null,
    account_context:
      input.tool === "compare_accounts"
        ? { accounts: input.context.accounts ?? [], recorded_as: input.context.account ?? null }
        : { account: input.context.account ?? "recorded account", recorded: false },
    request_characteristics: twinjarRequestCharacteristics(input.args),
    response_summary: output,
    verification_status: "observed",
    note:
      "Observed through Twinjar; this is not a verified finding. Twinjar masks sign-in cookies and tokens, " +
      "but masking is not a guarantee — treat this data as potentially sensitive.",
  }
  return observation
}

/**
 * Persist one replay/compare observation through the existing evidence
 * pipeline. Best effort: a storage failure never breaks the tool result.
 */
export async function captureTwinjarObservation(input: TwinjarEvidenceInput): Promise<TwinjarEvidenceResult> {
  try {
    const observation = buildTwinjarObservation(input)
    const body = JSON.stringify(observation, null, 2)
    const baseDir = input.evidenceBaseDir ?? StoragePaths.evidenceDir
    const collector =
      input.collector ?? new EvidenceCollector(baseDir, ConfigLoader.loadEvidenceConfig())
    const packageId = `twinjar-${input.tool.replace(/_/g, "-")}-${Date.now().toString(36)}-${randomBytes(2).toString("hex")}`
    const artifact = await collector.saveLog(input.engagementId, packageId, body)
    const manifest = await collector.createPackage(input.engagementId, packageId, [artifact], {
      source_tool: "twinjar",
      target_url: input.context.url,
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
