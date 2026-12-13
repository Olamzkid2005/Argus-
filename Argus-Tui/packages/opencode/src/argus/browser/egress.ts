/**
 * Browser egress attestation — the only thing that may claim ENFORCED.
 *
 * `ARGUS_STRICT_EGRESS` *requests* strict mode. Nothing in the environment can
 * prove that a boundary exists: an operator who wants enforcement must produce
 * a live attestation from the Argus browser supervisor, and every field in it
 * is re-checked here at runtime. An environment variable (including the old
 * `ARGUS_BROWSER_EGRESS_ENFORCED=1`) is deliberately not consulted anywhere in
 * this module.
 *
 * The checks map one-to-one to the conditions in the boundary design:
 *   journal          durable egress journal accepted a record at launch;
 *   os_boundary      a confined child could not open a direct socket;
 *   browser_started  the Argus-managed Chromium process is running;
 *   attested         all of the above held at the same time.
 */

/** The prepared boundary from the supervisor. Not proof of enforcement. */
export interface BrowserEgressLaunch {
  version: 2
  run_id: string
  engagement_id: string
  scope_fingerprint: string
  proxy_url: string
  proxy_attest_url: string
  proxy_finalize_url: string
  proxy_token: string
  profile_dir: string
  executable_path: string
  identity_path: string
  injected_args: string[]
  seatbelt_profile_path: string
  seatbelt_profile_sha256: string
  browser_path: string
  platform: string
  mechanism: string
  checks: Record<string, boolean>
  canary_nonce: string
  created_at: string
  expires_at: string
  journal_backend: string
  journal_path: string
  /** Mandatory V2 identity. A missing value means no V2 boundary. */
  slot_id: string
  proxy_instance_id: string
  policy_version: string
  policy_expires_at: string
  network_backend: string
  proxy_socket_path: string
}

export interface BrowserEgressAttestation {
  version: 2
  run_id: string
  engagement_id: string
  scope_fingerprint: string
  proxy_url: string
  proxy_attest_url: string
  proxy_token: string
  profile_dir: string
  executable_path: string
  launch_args: string[]
  seatbelt_profile_path: string
  seatbelt_profile_sha256: string
  browser_path: string
  platform: string
  mechanism: string
  checks: Record<string, boolean>
  canary_nonce: string
  created_at: string
  expires_at: string
  journal_backend: string
  journal_path: string
  cdp_url: string
  browser_pid: number
  /** The managed browser's argv as read from the OS at attestation time. */
  observed_command_line: string
  /** Mandatory V2 identity, re-checked against the live proxy. */
  slot_id: string
  proxy_instance_id: string
  policy_version: string
  policy_expires_at: string
  network_backend: string
}

import { execFile } from "node:child_process"
import { promisify } from "node:util"

const execFileAsync = promisify(execFile)

function runCommand(
  command: string,
  args: string[],
): Promise<{ stdout: string; stderr: string }> {
  return execFileAsync(command, args, { timeout: 5000 }) as Promise<{
    stdout: string
    stderr: string
  }>
}

export class BrowserEgressAttestationError extends Error {
  readonly reason: string

  constructor(reason: string) {
    super(`Browser egress is not enforced: ${reason}`)
    this.name = "BrowserEgressAttestationError"
    this.reason = reason
  }
}

const LOOPBACK = /^http:\/\/127\.0\.0\.1:\d+$/

/** Loopback-only HTTP endpoint. Anything else is not the Argus proxy. */
export function isLoopbackUrl(value: string): boolean {
  return LOOPBACK.test(value)
}

function expired(attestation: BrowserEgressAttestation, now = Date.now()): boolean {
  const expires = Date.parse(attestation.expires_at)
  return !Number.isFinite(expires) || expires <= now
}

/**
 * Whether this attestation claims, and is shaped like, a verified boundary.
 *
 * This is the static half; `verifyBrowserEgress` performs the live checks
 * (process command line and the proxy's own attestation endpoint) before an
 * engine may execute a navigation.
 */
export function browserBoundaryEnforced(
  attestation: BrowserEgressAttestation | null | undefined,
  now = Date.now(),
): boolean {
  if (!attestation) return false
  if (attestation.version !== 2) return false
  // Every V2 identity field is mandatory. A legacy or partial attestation
  // cannot be upgraded by supplying some fields: all of them must be present.
  for (const value of [
    attestation.engagement_id,
    attestation.run_id,
    attestation.slot_id,
    attestation.proxy_instance_id,
    attestation.policy_version,
    attestation.canary_nonce,
  ]) {
    if (typeof value !== "string" || value.trim() === "") return false
  }
  const platform = (attestation.platform ?? "").toLowerCase()
  // Linux is accepted only with the network-namespace backend. A Linux
  // attestation that claims anything else did not prove a boundary.
  const linuxNamespace = platform === "linux" && attestation.network_backend === "netns"
  if (platform !== "darwin" && !linuxNamespace) return false
  if (!attestation.mechanism) return false
  if (!attestation.checks || attestation.checks.attested !== true) return false
  if (attestation.checks.policy_active !== true) return false
  if (attestation.checks.journal !== true) return false
  if (attestation.checks.os_boundary !== true) return false
  if (attestation.checks.browser_started !== true) return false
  if (attestation.checks.proxy_traffic !== true) return false
  if (attestation.checks.identity !== true) return false
  if (!attestation.profile_dir || !attestation.seatbelt_profile_sha256) return false
  if (!isLoopbackUrl(attestation.proxy_url)) return false
  if (!Number.isInteger(attestation.browser_pid) || attestation.browser_pid <= 0) return false
  if (!attestation.canary_nonce) return false
  if (expired(attestation, now)) return false
  // An authorization window that has closed authorizes nothing, even when the
  // process it launched is still running. An empty value means no expiry was
  // configured; a non-empty value must be a valid future timestamp.
  if (attestation.policy_expires_at) {
    const policyExpires = Date.parse(attestation.policy_expires_at)
    if (!Number.isFinite(policyExpires) || policyExpires <= now) return false
  }
  return true
}

export interface VerifyDeps {
  fetch?: (
    input: string,
    init?: { headers?: Record<string, string>; signal?: AbortSignal },
  ) => Promise<{
    ok: boolean
    status: number
    text(): Promise<string>
  }>
  commandLine?: (pid: number) => Promise<string>
  now?: () => number
}

/** The managed browser's observed argv, read from the OS. */
export async function defaultCommandLine(pid: number): Promise<string> {
  try {
    const completed = await runCommand("ps", ["-p", String(pid), "-o", "command="])
    return completed.stdout.trim()
  } catch {
    return ""
  }
}

/**
 * Re-check an attestation against live facts.
 *
 * Three independent observations must agree: the claimed browser process is
 * alive with the dedicated profile and forced proxy on its command line, the
 * proxy serving this run answers with the same identity, and the attestation
 * has not expired. Any mismatch is a refusal.
 */
export async function verifyBrowserEgress(
  attestation: BrowserEgressAttestation | null | undefined,
  deps: VerifyDeps = {},
): Promise<void> {
  if (!browserBoundaryEnforced(attestation, (deps.now ?? Date.now)())) {
    throw new BrowserEgressAttestationError(
      "the attestation is missing, expired, or does not prove a boundary",
    )
  }
  const record = attestation as BrowserEgressAttestation

  const readCommand = deps.commandLine ?? defaultCommandLine
  let commandLine = ""
  try {
    commandLine = await readCommand(record.browser_pid)
  } catch (error) {
    throw new BrowserEgressAttestationError(
      `the managed browser process could not be inspected: ${String(error)}`,
    )
  }
  if (!commandLine) {
    throw new BrowserEgressAttestationError(
      "the expected Argus-managed browser process is not running",
    )
  }
  if (!commandLine.includes(`--user-data-dir=${record.profile_dir}`)) {
    throw new BrowserEgressAttestationError(
      "the running browser is not using the dedicated engagement profile",
    )
  }
  if (!commandLine.includes("--proxy-server=")) {
    throw new BrowserEgressAttestationError(
      "the running browser has no forced proxy",
    )
  }
  if (commandLine.includes("--no-proxy-server")) {
    throw new BrowserEgressAttestationError(
      "the running browser disables the proxy",
    )
  }

  const request = deps.fetch ?? (fetch as VerifyDeps["fetch"])
  if (!request) {
    throw new BrowserEgressAttestationError("no HTTP client available for attestation")
  }
  let response: Awaited<ReturnType<NonNullable<VerifyDeps["fetch"]>>>
  try {
    response = await request(record.proxy_attest_url, {
      headers: { "x-argus-egress-token": record.proxy_token },
      // A proxy that stops answering must fail verification, not hang it.
      signal: AbortSignal.timeout(5_000),
    })
  } catch (error) {
    throw new BrowserEgressAttestationError(
      `the egress proxy did not answer: ${String(error)}`,
    )
  }
  if (!response.ok) {
    throw new BrowserEgressAttestationError(
      `the egress proxy refused attestation (status ${response.status})`,
    )
  }
  let live: {
    version?: number
    run_id?: string
    engagement_id?: string
    canary_nonce?: string
    checks?: Record<string, boolean>
    slot_id?: string
    proxy_instance_id?: string
    policy_version?: string
    policy_expires_at?: string
    network_backend?: string
    live?: { browser_command_line?: string }
  }
  try {
    live = JSON.parse(await response.text())
  } catch {
    throw new BrowserEgressAttestationError("the proxy attestation is not valid JSON")
  }
  // Exact V2 identity equality, including missing values. A proxy response
  // that omits an identity field cannot inherit the attestation's identity.
  if (live.version !== 2) {
    throw new BrowserEgressAttestationError("the live proxy is not a V2 boundary")
  }
  if (live.run_id !== record.run_id) {
    throw new BrowserEgressAttestationError("the proxy belongs to a different run")
  }
  if (live.engagement_id !== record.engagement_id) {
    throw new BrowserEgressAttestationError(
      "the proxy is not bound to this engagement",
    )
  }
  if (live.canary_nonce !== record.canary_nonce) {
    throw new BrowserEgressAttestationError("the canary nonce does not match this run")
  }
  if (!live.slot_id || live.slot_id !== record.slot_id) {
    throw new BrowserEgressAttestationError("the proxy belongs to a different browser slot")
  }
  if (!live.proxy_instance_id || live.proxy_instance_id !== record.proxy_instance_id) {
    throw new BrowserEgressAttestationError("the proxy belongs to a different proxy instance")
  }
  if (!live.policy_version || live.policy_version !== record.policy_version) {
    throw new BrowserEgressAttestationError("the proxy belongs to a different policy version")
  }
  if (live.policy_expires_at !== record.policy_expires_at) {
    throw new BrowserEgressAttestationError("the proxy reports a different policy window")
  }
  if (!live.network_backend || live.network_backend !== record.network_backend) {
    throw new BrowserEgressAttestationError("the proxy reports a different network backend")
  }
  if (
    !live.checks ||
    live.checks.attested !== true ||
    live.checks.policy_active !== true
  ) {
    throw new BrowserEgressAttestationError("the proxy does not report a verified boundary")
  }
  const observed = live.live?.browser_command_line ?? ""
  if (observed && observed !== commandLine) {
    throw new BrowserEgressAttestationError(
      "the proxy and the process table disagree about the managed browser",
    )
  }
}
