/**
 * The strict-egress decision, resolved once for this process.
 *
 * Strict mode is an operator decision and it must mean the same thing to the
 * Python workers and to the browser engine. Python owns the flag store
 * (`ARGUS_FF_STRICT_EGRESS`, the ``STRICT_EGRESS`` feature flag), so this
 * module asks it for the decision instead of reimplementing the lookup. The
 * environment variable is still honoured locally for an immediate, offline
 * answer; it is the same precedence Python applies.
 *
 * Failure policy: a recognized environment value wins. An unrecognized value,
 * or a Python answer that cannot be read, resolves to *enabled* with a reason.
 * A mode that exists to prevent egress must never be relaxed because its
 * configuration was unreadable.
 */

import { execFileSync } from "node:child_process"
import { existsSync } from "node:fs"
import { join } from "node:path"

import { findWorkersDir } from "./egress-bridge"

export interface StrictEgressDecision {
  enabled: boolean
  source: string
  reason: string
}

const TRUE_VALUES = new Set(["1", "true", "yes", "on"])
const FALSE_VALUES = new Set(["0", "false", "no", "off"])
const ENV_VAR = "ARGUS_STRICT_EGRESS"

/** Parse only the environment. `null` means the variable did not decide. */
export function strictEgressFromEnvironment(
  env: NodeJS.ProcessEnv = process.env,
): StrictEgressDecision | null {
  const raw = env[ENV_VAR]
  if (raw === undefined) return null
  const value = raw.trim().toLowerCase()
  if (TRUE_VALUES.has(value)) return { enabled: true, source: "environment", reason: "" }
  if (FALSE_VALUES.has(value)) return { enabled: false, source: "environment", reason: "" }
  if (value.length === 0) return null
  return {
    enabled: true,
    source: "environment",
    reason:
      `${ENV_VAR}=${JSON.stringify(value)} is not a recognized strict-egress ` +
      "value; refusing to assume permissive",
  }
}

function pythonFor(workersDir: string): string {
  const configured = process.env.ARGUS_PYTHON?.trim()
  if (configured) return configured
  const venv = join(workersDir, ".venv", "bin", "python")
  if (existsSync(venv)) return venv
  return "python3"
}

/**
 * Ask the Python workers for the authoritative decision.
 *
 * Throws when it cannot be established; the caller turns that into a
 * fail-closed answer.
 */
export function queryStrictEgress(): StrictEgressDecision {
  const workersDir = findWorkersDir()
  if (!workersDir) {
    throw new Error("argus-workers was not found, so the strict-egress flag cannot be read")
  }
  const output = execFileSync(
    pythonFor(workersDir),
    ["-m", "runtime.strict_mode", "--json"],
    {
      cwd: workersDir,
      encoding: "utf-8",
      timeout: 5_000,
      env: { ...process.env },
      stdio: ["ignore", "pipe", "pipe"],
    },
  )
  const payload = JSON.parse(output) as {
    enabled?: unknown
    source?: unknown
    reason?: unknown
  }
  if (typeof payload?.enabled !== "boolean") {
    throw new Error("the strict-egress helper did not answer with a boolean decision")
  }
  return {
    enabled: payload.enabled,
    source: typeof payload.source === "string" ? payload.source : "python",
    reason: typeof payload.reason === "string" ? payload.reason : "",
  }
}

let cached: StrictEgressDecision | null = null

/** The decision for this process, resolved once. */
export function resolveStrictEgress(options?: {
  /** Test seam: return null when the configuration cannot be established. */
  query?: () => StrictEgressDecision | null
}): StrictEgressDecision {
  // The environment is the operator's immediate answer and stays live: a
  // supervisor may set it for a child run. Only the flag-store answer (a
  // subprocess query) is cached for the process lifetime.
  const fromEnvironment = strictEgressFromEnvironment(process.env)
  if (fromEnvironment) return fromEnvironment
  if (cached) return cached
  const query = options?.query ?? queryStrictEgress
  try {
    const answer = query()
    if (answer) {
      cached = answer
      return cached
    }
    cached = {
      enabled: true,
      source: "unreadable",
      reason: "the strict-egress configuration could not be established; refusing to assume permissive",
    }
    return cached
  } catch (error) {
    cached = {
      enabled: true,
      source: "unreadable",
      reason:
        "the strict-egress configuration could not be read " +
        `(${error instanceof Error ? error.message : String(error)}); refusing to assume permissive`,
    }
    return cached
  }
}

/** Test seam: forget the resolved decision. */
export function resetStrictEgress(): void {
  cached = null
}
