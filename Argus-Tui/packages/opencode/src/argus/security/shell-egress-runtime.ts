/**
 * Runtime wiring for the shell/webfetch egress gate.
 *
 * Combines the dependency-free decision logic (`shell-egress.ts`) with:
 *  - the engagement scope decision (`checkShellDestination`),
 *  - a durable JSONL audit record for every network decision, and
 *  - an investigation-activity event in the Python supervision store.
 *
 * Audit failure on an allow decision refuses the command: a network action
 * that cannot be attributed must not run.
 */
import { appendFileSync, mkdirSync, readFileSync, statSync } from "node:fs"
import { homedir } from "node:os"
import { join } from "node:path"
import { spawn } from "node:child_process"

import { checkShellDestination, findProjectRoot } from "../../tool/argus-tools"
import type { ToolEgressIdentity } from "../engagement/tool-context"
import {
  checkFetchEgress,
  checkShellEgress,
  type ShellEgressDecision,
} from "./shell-egress"

const MAX_SCRIPT_BYTES = 256 * 1024

function dataDir(): string {
  const configured = (process.env.ARGUS_DATA_DIR ?? "").trim()
  return configured || join(homedir(), ".argus")
}

function auditFile(): string {
  return join(dataDir(), "audit", "shell-egress.jsonl")
}

/** Redact credentials before a command enters the audit log or an event. */
export function redactCommand(command: string, limit = 500): string {
  let text = String(command ?? "")
  text = text.replace(/(authorization\s*[:=]\s*)(?:bearer\s+)?[^\s'"]+/gi, "$1[redacted]")
  text = text.replace(/\bBearer\s+[A-Za-z0-9._~+/-]+=*/gi, "Bearer [redacted]")
  text = text.replace(/([?&](?:token|key|secret|password|passwd|sig|signature|auth)=)[^&\s'"]+/gi, "$1[redacted]")
  text = text.replace(/(\/\/[^/\s:@]+):[^/\s@]+@/g, "$1:[redacted]@")
  text = text.replace(/\s+/g, " ").trim()
  return text.length > limit ? text.slice(0, limit) + "…" : text
}

function readScript(path: string): string | undefined {
  try {
    const stat = statSync(path)
    if (!stat.isFile() || stat.size > MAX_SCRIPT_BYTES) return undefined
    return readFileSync(path, "utf-8")
  } catch {
    return undefined
  }
}

function writeAudit(record: Record<string, unknown>): boolean {
  try {
    const file = auditFile()
    mkdirSync(join(dataDir(), "audit"), { recursive: true })
    appendFileSync(file, JSON.stringify(record) + "\n", "utf-8")
    return true
  } catch {
    return false
  }
}

/** Best-effort activity event in the Python supervision store. */
export function recordEgressActivity(payload: Record<string, unknown>): void {
  try {
    const root = findProjectRoot()
    if (!root) return
    const script = join(root, "argus-workers", "tools", "investigation_supervision.py")
    const python = (process.env.ARGUS_PYTHON ?? "").trim() || "python3"
    const child = spawn(python, [script, "activity", "--json"], {
      cwd: join(root, "argus-workers"),
      env: process.env,
      stdio: ["pipe", "ignore", "ignore"],
    })
    child.on("error", () => {})
    child.stdin?.end(JSON.stringify(payload))
    child.unref()
  } catch {
    // Telemetry must never break the tool path.
  }
}

function auditAndRecord(
  tool: string,
  command: string,
  decision: ShellEgressDecision,
  identity: ToolEgressIdentity | undefined,
): ShellEgressDecision {
  const bound = identity?.kind === "bound" ? identity : undefined
  const engagementId = bound?.engagementId ?? ""
  const record = {
    at: new Date().toISOString(),
    tool,
    engagement_id: engagementId,
    target: bound?.target ?? "",
    ...(identity?.kind === "invalid" ? { identity_error: identity.error } : {}),
    decision: decision.allowed ? "allowed" : "denied",
    reason: decision.reason,
    destinations: decision.destinations,
    network_tools: decision.tools,
    command: redactCommand(command),
  }
  const audited = writeAudit(record)
  if (decision.allowed && !audited) {
    return {
      ...decision,
      allowed: false,
      reason: "network access refused: the egress decision could not be written to the audit log",
    }
  }
  if (engagementId && (decision.allowed || decision.destinations.length > 0 || decision.tools.length > 0)) {
    recordEgressActivity({
      engagement_id: engagementId,
      kind: decision.allowed ? "activity" : "blocked",
      tool,
      endpoint: decision.destinations[0] ?? "",
      signature: `${tool}:${decision.allowed ? "allowed" : "denied"}:${decision.destinations[0] ?? decision.tools[0] ?? ""}`,
      material: false,
      outcome_class: decision.allowed ? "NETWORK_AUTHORIZED" : "NETWORK_DENIED",
      response_class: decision.allowed ? "" : "egress_denied",
      payload: {
        destinations: decision.destinations,
        network_tools: decision.tools,
        reason: decision.reason,
        unsuccessful: !decision.allowed,
        source: "tui_shell_egress",
      },
    })
  }
  return decision
}

/**
 * Check and audit one shell command before it is spawned.
 *
 * `identity` comes from the calling session's validated binding. When the
 * session binding exists but cannot be validated, network commands fail closed
 * while local commands stay available. An unbound ordinary session keeps its
 * existing operator-scope behaviour and is never attributed to a stale run.
 */
export function enforceShellEgress(
  command: string,
  cwd?: string,
  identity?: ToolEgressIdentity,
): ShellEgressDecision {
  const decision =
    identity?.kind === "invalid"
      ? checkShellEgress(command, {
          checkDestination: () => ({
            ok: false,
            reason:
              "network access refused: the session engagement binding could not be resolved " +
              `(${identity.error})`,
          }),
          readFile: readScript,
          cwd,
        })
      : checkShellEgress(command, {
          checkDestination: checkShellDestination,
          readFile: readScript,
          cwd,
        })
  return auditAndRecord("shell", command, decision, identity)
}

/** Check and audit one webfetch URL before the request is made. */
export function enforceFetchEgress(
  url: string,
  identity?: ToolEgressIdentity,
): { ok: true } | { ok: false; reason: string } {
  const bound = identity?.kind === "bound" ? identity : undefined
  const engagementId = bound?.engagementId ?? ""
  if (identity?.kind === "invalid") {
    const reason =
      "network access refused: the session engagement binding could not be resolved " +
      `(${identity.error})`
    writeAudit({
      at: new Date().toISOString(),
      tool: "webfetch",
      engagement_id: "",
      target: "",
      identity_error: identity.error,
      decision: "denied",
      reason,
      destinations: [url],
    })
    return { ok: false, reason }
  }
  const verdict = checkFetchEgress(url, { checkDestination: checkShellDestination })
  if (verdict.ok) {
    const audited = writeAudit({
      at: new Date().toISOString(),
      tool: "webfetch",
      engagement_id: engagementId,
      target: bound?.target ?? "",
      decision: "allowed",
      reason: `destination authorized: ${url}`,
      destinations: [url],
    })
    if (!audited) {
      return {
        ok: false,
        reason:
          "network access refused: the egress decision could not be written to the audit log",
      }
    }
    if (engagementId) {
      recordEgressActivity({
        engagement_id: engagementId,
        kind: "activity",
        tool: "webfetch",
        endpoint: url,
        signature: `webfetch:allowed:${url}`,
        material: false,
        outcome_class: "NETWORK_AUTHORIZED",
        response_class: "",
        payload: {
          destination: url,
          reason: "destination authorized",
          unsuccessful: false,
          source: "tui_webfetch_egress",
        },
      })
    }
    return verdict
  }
  writeAudit({
    at: new Date().toISOString(),
    tool: "webfetch",
    engagement_id: engagementId,
    target: bound?.target ?? "",
    decision: "denied",
    reason: verdict.reason,
    destinations: [url],
  })
  if (engagementId) {
    recordEgressActivity({
      engagement_id: engagementId,
      kind: "blocked",
      tool: "webfetch",
      endpoint: url,
      signature: `webfetch:denied:${url}`,
      material: false,
      outcome_class: "NETWORK_DENIED",
      response_class: "egress_denied",
      payload: {
        destination: url,
        reason: verdict.reason,
        unsuccessful: true,
        source: "tui_webfetch_egress",
      },
    })
  }
  return verdict
}
