/**
 * Bridge to the Argus browser egress supervisor (Python).
 *
 * The authorization engine, DNS/IP policy and durable journal already live in
 * `argus-workers`. Rather than reimplement any of them in TypeScript, the
 * driver starts the supervisor, which:
 *
 *   1. allocates a dedicated profile and a per-run proxy token;
 *   2. starts the authorizing proxy and proves the journal is operational;
 *   3. writes a launcher that forces that profile and the egress flags onto
 *      Chromium, then execs it under the Seatbelt profile;
 *   4. attests the *running* browser only after the driver proves the proxy
 *      path with a canary, or refuses.
 *
 * The supervisor process stays alive for the lifetime of the browser: its
 * stdin closing stops the browser and the proxy, and with the proxy gone the
 * OS boundary leaves the browser no egress path.
 */

import { spawn, type ChildProcess } from "node:child_process"
import { randomUUID } from "node:crypto"
import { existsSync } from "node:fs"
import { dirname, join, resolve } from "node:path"
import type { Browser, BrowserContext } from "playwright"
import {
  BrowserEgressAttestationError,
  browserBoundaryEnforced,
  verifyBrowserEgress,
  type BrowserEgressAttestation,
  type BrowserEgressLaunch,
} from "./egress"
import { policyIdentity } from "./policy-identity"

export interface BrowserEgressRequest {
  /** Engagement the boundary is bound to. Required: an unbound boundary is refused. */
  engagementId: string
  allowedTargets?: string[]
  blockedTargets?: string[]
  mode?: "allowlist" | "deny_by_default" | string
  /** Root for per-run profile directories. Defaults to the supervisor's own. */
  runRoot?: string
  /** Explicit Chromium build. Defaults to the supervisor's discovery. */
  browserPath?: string
  /** The `argus-workers` checkout. Defaults to discovery from the caller. */
  workersDir?: string
  /** Python interpreter. Defaults to the workers venv, then `python3`. */
  pythonPath?: string
  /** Isolated continuity-journal database (tests, per-run journals). */
  journalPath?: string
  /** Slot reserved by the capacity limiter; bound into the supervisor. */
  slotId?: string
  /** Authorization expiry propagated to the supervisor. */
  policyExpiresAt?: string
  /**
   * Explicit non-production opt-in for the Linux network-namespace backend.
   * Linux confines the network path but not the renderer or host filesystem,
   * so production engagement execution is refused without this. It is never
   * read from the environment and is refused when NODE_ENV is production.
   */
  allowNetworkOnly?: boolean
  timeoutMs?: number
}

export interface ConfinedBrowserSession {
  /** The prepared boundary: launcher, profile, proxy. Not proof of enforcement. */
  readonly launch: BrowserEgressLaunch
  /** Set only after a running browser has been attested. */
  readonly attestation: BrowserEgressAttestation | null
  /** Explicit non-production opt-in for a network-only (Linux) boundary. */
  readonly allowNetworkOnly: boolean
  /**
   * Launch Chromium through the Argus launcher using Playwright's own
   * transport, prove the proxy path with the canary, then attest and verify.
   * Throws when any step fails; it never falls back to an unconfined browser.
   */
  launchBrowser(headless: boolean): Promise<Browser>
  /** Live re-verification; throws when any condition no longer holds. */
  verify(): Promise<void>
  /** Invalidate authorization immediately; the supervisor stops the browser/proxy. */
  revoke(reason?: string): Promise<void>
  stop(): Promise<void>
}

export class BrowserEgressUnsupportedError extends Error {
  constructor(message: string) {
    super(message)
    this.name = "BrowserEgressUnsupportedError"
  }
}

const PROBE_HOST = "argus-egress-canary.invalid"
const PROBE_PATH = "/__argus_canary__"

function candidateWorkersDirs(): string[] {
  const candidates: string[] = []
  if (process.env.ARGUS_WORKERS_DIR) candidates.push(process.env.ARGUS_WORKERS_DIR)
  let current = process.cwd()
  for (let depth = 0; depth < 6; depth += 1) {
    candidates.push(join(current, "argus-workers"))
    const parent = dirname(current)
    if (parent === current) break
    current = parent
  }
  return candidates
}

/** Locate the workers checkout by its supervisor module, never by a guess. */
export function findWorkersDir(explicit?: string): string | null {
  if (explicit) {
    return existsSync(join(explicit, "runtime", "browser_egress.py")) ? resolve(explicit) : null
  }
  for (const candidate of candidateWorkersDirs()) {
    if (existsSync(join(candidate, "runtime", "browser_egress.py"))) return resolve(candidate)
  }
  return null
}

function pythonFor(workersDir: string, explicit?: string): string {
  if (explicit) return explicit
  const configured = process.env.ARGUS_PYTHON
  if (configured) return configured
  const venv = join(workersDir, ".venv", "bin", "python")
  if (existsSync(venv)) return venv
  return "python3"
}

function readLine(stream: NodeJS.ReadableStream, timeoutMs: number): Promise<string> {
  return new Promise((resolvePromise, reject) => {
    let buffer = ""
    const timer = setTimeout(() => {
      cleanup()
      reject(new Error("the browser egress supervisor did not answer in time"))
    }, timeoutMs)
    const onData = (chunk: Buffer | string) => {
      buffer += chunk.toString()
      const index = buffer.indexOf("\n")
      if (index === -1) return
      const line = buffer.slice(0, index)
      cleanup()
      resolvePromise(line)
    }
    const onEnd = () => {
      cleanup()
      reject(new Error("the browser egress supervisor exited before answering"))
    }
    const cleanup = () => {
      clearTimeout(timer)
      stream.off("data", onData)
      stream.off("end", onEnd)
    }
    stream.on("data", onData)
    stream.on("end", onEnd)
  })
}

/**
 * Start a confined browser session, or fail.
 *
 * A refusal from the supervisor is re-thrown with its reason; there is no
 * fallback to an unconfined launch, because that is precisely the downgrade
 * strict mode exists to prevent.
 */
export async function startBrowserEgress(
  request: BrowserEgressRequest,
): Promise<ConfinedBrowserSession> {
  if (!request.engagementId) {
    throw new BrowserEgressUnsupportedError(
      "browser egress requires an engagement to bind the boundary to",
    )
  }
  // Every session has a slot identity even when the caller did not supply one.
  // The supervisor must echo this exact value back; there is no optional path.
  const effectiveSlotId = request.slotId?.trim() || `slot-${randomUUID()}`
  const workersDir = findWorkersDir(request.workersDir)
  if (!workersDir) {
    throw new BrowserEgressUnsupportedError(
      "the Argus egress supervisor (argus-workers/runtime/browser_egress.py) was not found",
    )
  }
  const python = pythonFor(workersDir, request.pythonPath)
  const child: ChildProcess = spawn(python, ["-m", "runtime.browser_egress", "serve"], {
    cwd: workersDir,
    env: { ...process.env },
    stdio: ["pipe", "pipe", "pipe"],
  })

  const stderr: string[] = []
  child.stderr?.on("data", (chunk: Buffer) => {
    const text = chunk.toString()
    stderr.push(text)
    if (stderr.length > 50) stderr.shift()
    if (process.env.ARGUS_BROWSER_EGRESS_DEBUG === "1") process.stderr.write(text)
  })
  const exited = new Promise<number>((resolveExit) => {
    child.once("exit", (code) => resolveExit(code ?? -1))
  })

  child.stdin?.write(
    JSON.stringify({
      engagement_id: request.engagementId,
      allowed_targets: request.allowedTargets ?? [],
      blocked_targets: request.blockedTargets ?? [],
      mode: request.mode ?? "allowlist",
      run_root: request.runRoot,
      browser_path: request.browserPath,
      journal_path: request.journalPath,
      slot_id: effectiveSlotId,
      policy_expires_at: request.policyExpiresAt ?? "",
    }) + "\n",
  )

  const supervisorStderr = () => (stderr.length ? `\n${stderr.join("").trim().slice(-800)}` : "")

  let answer: { error: string | null; reason?: string; launch: BrowserEgressLaunch | null }
  try {
    answer = JSON.parse(await readLine(child.stdout!, request.timeoutMs ?? 60_000))
  } catch (error) {
    child.stdin?.end()
    child.kill("SIGTERM")
    throw new BrowserEgressUnsupportedError(
      `the browser egress supervisor failed: ${String(error)}${supervisorStderr()}`,
    )
  }

  if (answer.error || !answer.launch) {
    child.stdin?.end()
    child.kill("SIGTERM")
    const message = `${answer.error ?? "failed"}: ${answer.reason ?? "no launch descriptor"}${supervisorStderr()}`
    if (answer.error === "BrowserEgressUnsupported") {
      throw new BrowserEgressUnsupportedError(message)
    }
    throw new BrowserEgressAttestationError(message)
  }

  const launchInfo = answer.launch
  const rejectLaunch = (reason: string): never => {
    child.stdin?.end()
    child.kill("SIGTERM")
    throw new BrowserEgressAttestationError(reason)
  }
  if (launchInfo.version !== 2) {
    throw rejectLaunch("the supervisor did not return a V2 slot-bound launch")
  }
  const platform = (launchInfo.platform ?? "").toLowerCase()
  const backend = launchInfo.network_backend ?? ""
  if (platform !== "darwin" && !(platform === "linux" && backend === "netns")) {
    child.stdin?.end()
    child.kill("SIGTERM")
    throw new BrowserEgressUnsupportedError(
      `browser egress is not supported on ${launchInfo.platform} (${backend || "no backend"})`,
    )
  }
  if (platform === "linux" && backend === "netns" && request.allowNetworkOnly !== true) {
    child.stdin?.end()
    child.kill("SIGTERM")
    throw new BrowserEgressUnsupportedError(
      "Linux browser confinement is network-only: Chromium runs with --no-sandbox and " +
        "host filesystem, AF_UNIX sockets and processes remain visible. Production " +
        "engagement execution on this backend is refused until renderer and filesystem " +
        "containment is established.",
    )
  }
  const allowNetworkOnly = request.allowNetworkOnly === true
  if (request.allowNetworkOnly === true && process.env.NODE_ENV === "production") {
    child.stdin?.end()
    child.kill("SIGTERM")
    throw new BrowserEgressUnsupportedError(
      "the network-only backend opt-in is a non-production test seam and is refused in production",
    )
  }
  if (!launchInfo.run_id || launchInfo.run_id.trim() === "") {
    throw rejectLaunch("the launch is missing its run identity")
  }
  if (launchInfo.slot_id !== effectiveSlotId) {
    throw rejectLaunch("the supervisor bound the boundary to a different browser slot")
  }
  if (!launchInfo.proxy_instance_id || launchInfo.proxy_instance_id.trim() === "") {
    throw rejectLaunch("the launch is missing its proxy instance identity")
  }
  if (!launchInfo.policy_version || launchInfo.policy_version.trim() === "") {
    throw rejectLaunch("the launch is missing its policy version")
  }
  if (launchInfo.engagement_id !== request.engagementId) {
    throw rejectLaunch("the supervisor bound the boundary to a different engagement")
  }
  const expectedPolicy = policyIdentity(
    request.engagementId,
    request.mode ?? "allowlist",
    request.allowedTargets ?? [],
    request.blockedTargets ?? [],
    request.policyExpiresAt ?? "",
  )
  if (launchInfo.policy_version !== expectedPolicy) {
    throw rejectLaunch(
      "the supervisor bound the boundary to a different policy than this driver resolved",
    )
  }
  if (!launchInfo.scope_fingerprint || launchInfo.scope_fingerprint.trim() === "") {
    throw rejectLaunch("the launch is missing its scope fingerprint")
  }
  if (launchInfo.policy_expires_at !== (request.policyExpiresAt ?? "")) {
    throw rejectLaunch("the supervisor changed the policy expiry this driver resolved")
  }

  let stopped = false
  let attestation: BrowserEgressAttestation | null = null

  const stop = async () => {
    if (stopped) return
    stopped = true
    try {
      // Closing stdin is the supervisor's shutdown signal: it kills the
      // browser it launched and stops the proxy.
      child.stdin?.end()
    } catch {
      // The supervisor may already have closed its input.
    }
    const code = await Promise.race([
      exited,
      new Promise<number>((resolveTimeout) => setTimeout(() => resolveTimeout(-1), 5_000)),
    ])
    if (code === -1) child.kill("SIGKILL")
  }

  const assertCanary = async (context: BrowserContext) => {
    const page = await context.newPage()
    try {
      await page.goto(`http://${PROBE_HOST}${PROBE_PATH}`, {
        waitUntil: "domcontentloaded",
        timeout: 15_000,
      })
      const body = (await page.textContent("body"))?.trim() ?? ""
      if (body !== launchInfo.canary_nonce) {
        throw new BrowserEgressAttestationError(
          "the browser's traffic did not traverse the attested proxy",
        )
      }
    } catch (error) {
      if (error instanceof BrowserEgressAttestationError) throw error
      throw new BrowserEgressAttestationError(
        `the browser could not reach the attested proxy: ${String(error)}`,
      )
    } finally {
      await page.close().catch(() => {})
    }
  }

  const finalize = async (): Promise<BrowserEgressAttestation> => {
    let response: Response
    try {
      response = await fetch(launchInfo.proxy_finalize_url, {
        headers: { "x-argus-egress-token": launchInfo.proxy_token },
      })
    } catch (error) {
      throw new BrowserEgressAttestationError(
        `the egress supervisor could not attest the browser: ${String(error)}`,
      )
    }
    if (!response.ok) {
      throw new BrowserEgressAttestationError(
        `the egress supervisor refused to attest the browser (status ${response.status}): ` +
          (await response.text()).slice(0, 300),
      )
    }
    const record = (await response.json()) as BrowserEgressAttestation
    // The final attestation must bind the same run, engagement, slot, proxy,
    // policy and canary as the launch descriptor. Missing or different values
    // are a refusal, never a partial match.
    if (record.version !== 2) {
      throw new BrowserEgressAttestationError("the attestation is not a V2 record")
    }
    for (const [name, expected] of [
      ["run_id", launchInfo.run_id],
      ["engagement_id", launchInfo.engagement_id],
      ["slot_id", launchInfo.slot_id],
      ["proxy_instance_id", launchInfo.proxy_instance_id],
      ["policy_version", launchInfo.policy_version],
      ["network_backend", launchInfo.network_backend],
      ["canary_nonce", launchInfo.canary_nonce],
    ] as const) {
      const actual = record[name]
      if (typeof actual !== "string" || actual === "" || actual !== expected) {
        throw new BrowserEgressAttestationError(
          `the attestation ${name} does not match the launch descriptor`,
        )
      }
    }
    // An empty policy window means no expiry was configured; it is still
    // compared exactly so a record cannot invent or drop one.
    if (record.policy_expires_at !== launchInfo.policy_expires_at) {
      throw new BrowserEgressAttestationError(
        "the attestation policy_expires_at does not match the launch descriptor",
      )
    }
    if (!browserBoundaryEnforced(record, Date.now(), { allowNetworkOnly })) {
      throw new BrowserEgressAttestationError(
        "the supervisor's attestation does not prove a boundary: " +
          JSON.stringify({
            checks: record.checks,
            platform: record.platform,
            boundary_class: record.boundary_class,
            pid: record.browser_pid,
            expires_at: record.expires_at,
            proxy_url: record.proxy_url,
          }),
      )
    }
    await verifyBrowserEgress(record, {}, { allowNetworkOnly })
    return record
  }

  const launchBrowser = async (headless: boolean): Promise<Browser> => {
    const { chromium } = await import("playwright")
    let browser: Browser
    try {
      browser = await chromium.launch({
        headless,
        executablePath: launchInfo.executable_path,
        // The launcher forces the same proxy endpoint onto Chromium's argv;
        // Playwright only supplies the per-run credential after the challenge.
        proxy: {
          server: launchInfo.proxy_url,
          username: "argus",
          password: launchInfo.proxy_token,
        },
      })
    } catch (error) {
      throw new BrowserEgressAttestationError(
        `the confined browser could not start: ${String(error)}`,
      )
    }
    const context = await browser.newContext()
    try {
      await assertCanary(context)
    } catch (error) {
      await browser.close().catch(() => {})
      throw error
    } finally {
      await context.close().catch(() => {})
    }
    try {
      attestation = await finalize()
    } catch (error) {
      await browser.close().catch(() => {})
      throw error
    }
    return browser
  }

  return {
    launch: launchInfo,
    get attestation() {
      return attestation
    },
    allowNetworkOnly,
    launchBrowser,
    async verify() {
      if (stopped) {
        throw new BrowserEgressAttestationError("the egress supervisor has stopped")
      }
      if (!attestation) {
        throw new BrowserEgressAttestationError(
          "no managed browser has been attested for this session",
        )
      }
      await verifyBrowserEgress(attestation, {}, { allowNetworkOnly })
    },
    async revoke(reason = "authorization was revoked") {
      if (stopped) return
      try {
        child.stdin?.write(JSON.stringify({ revoke: reason }) + "\n")
      } catch {
        // The supervisor process may already be gone; stop() below is the
        // fallback that kills it. Revocation must not be reported as done.
      }
      await new Promise<void>((resolveRevoke) => {
        const timer = setTimeout(resolveRevoke, 5_000)
        exited.then(() => {
          clearTimeout(timer)
          resolveRevoke()
        })
      })
      if (!stopped) {
        stopped = true
        try {
          child.stdin?.end()
        } catch {
          // Already closed.
        }
        const code = await Promise.race([
          exited,
          new Promise<number>((resolveTimeout) => setTimeout(() => resolveTimeout(-1), 5_000)),
        ])
        if (code === -1) child.kill("SIGKILL")
      }
      attestation = null
    },
    stop,
  }
}
