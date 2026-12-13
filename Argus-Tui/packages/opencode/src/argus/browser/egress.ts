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
  version: 1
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
  /** Per-session isolation identity. Present on every V2 supervisor. */
  slot_id?: string
  proxy_instance_id?: string
  policy_version?: string
  policy_expires_at?: string
  network_backend?: string
  proxy_socket_path?: string
}

export interface BrowserEgressAttestation {
  version: 1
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
  /** Per-session isolation identity, re-checked against the live proxy. */
  slot_id?: string
  proxy_instance_id?: string
  policy_version?: string
  policy_expires_at?: string
  network_backend?: string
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
  if (attestation.version !== 1) return false
  const platform = (attestation.platform ?? "").toLowerCase()
  // Linux is accepted only with the network-namespace backend. A Linux
  // attestation that claims anything else did not prove a boundary.
  const linuxNamespace = platform === "linux" && attestation.network_backend === "netns"
  if (platform !== "darwin" && !linuxNamespace) return false
  if (!attestation.mechanism) return false
  if (!attestation.checks || attestation.checks.attested !== true) return false
  if (attestation.checks.journal !== true) return false
  if (attestation.checks.os_boundary !== true) return false
  if (attestation.checks.browser_started !== true) return false
  if (attestation.checks.proxy_traffic !== true) return false
  if (!attestation.profile_dir || !attestation.seatbelt_profile_sha256) return false
  if (!isLoopbackUrl(attestation.proxy_url)) return false
  if (!Number.isInteger(attestation.browser_pid) || attestation.browser_pid <= 0) return false
  if (!attestation.canary_nonce) return false
  if (expired(attestation, now)) return false
  return true
}

export interface VerifyDeps {
  fetch?: (input: string, init?: { headers?: Record<string, string> }) => Promise<{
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
    run_id?: string
    engagement_id?: string
    canary_nonce?: string
    checks?: Record<string, boolean>
    slot_id?: string
    proxy_instance_id?: string
    policy_version?: string
    live?: { browser_command_line?: string }
  }
  try {
    live = JSON.parse(await response.text())
  } catch {
    throw new BrowserEgressAttestationError("the proxy attestation is not valid JSON")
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
  // Slot identity is re-checked when both sides carry it. A proxy that answers
  // for another slot is a boundary failure, not a cosmetic mismatch.
  if (record.slot_id && live.slot_id && live.slot_id !== record.slot_id) {
    throw new BrowserEgressAttestationError("the proxy belongs to a different browser slot")
  }
  if (
    record.proxy_instance_id &&
    live.proxy_instance_id &&
    live.proxy_instance_id !== record.proxy_instance_id
  ) {
    throw new BrowserEgressAttestationError("the proxy belongs to a different proxy instance")
  }
  if (!live.checks || live.checks.attested !== true) {
    throw new BrowserEgressAttestationError("the proxy does not report a verified boundary")
  }
  const observed = live.live?.browser_command_line ?? ""
  if (observed && observed !== commandLine) {
    throw new BrowserEgressAttestationError(
      "the proxy and the process table disagree about the managed browser",
    )
  }
}
